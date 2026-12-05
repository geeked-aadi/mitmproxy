"""FastAPI gateway implementing the frozen HTTP contract (127.0.0.1:8787)."""

from __future__ import annotations

import hashlib
import os
import threading
import time
from collections import defaultdict, deque
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from fastapi import Depends, FastAPI, File, Form, Header, HTTPException, UploadFile

from gateway.audit import BLOCKED_USER_TEXT, AuditLogger
from gateway.deberta import DebertaOnnxClassifier
from gateway.extract.extractor import extract_bytes
from gateway.extract.normalizer import describe_obfuscation, normalize_text
from gateway.models.schemas import (
    DetectionFinding,
    EventRecord,
    FileLink,
    OutputScanRequest,
    OutputScanResponse,
    ScanRequest,
    ScanResponse,
    Signal,
    Tier0,
    Tier0Match,
)
from gateway.output_rail import check_output
from gateway.policy import TRUST, PolicyEngine
from gateway.tier0 import tier0
from gateway.tier1 import Tier1
from gateway.tier2 import GREY_ZONE_LOW, ShortPromptStability, Tier2Recheck
from shared.block_reply import format_structured_block_reply, format_user_blocked_reply
from shared.env import load_env


class RateLimiter:
    """Simple per-IP sliding-window rate limiter (requests per 60 seconds)."""

    def __init__(self, rpm: int) -> None:
        self.rpm = rpm
        self._hits: dict[str, deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()

    def allow(self, key: str) -> bool:
        if self.rpm <= 0:
            return True
        now = time.monotonic()
        cutoff = now - 60.0
        with self._lock:
            q = self._hits[key]
            while q and q[0] < cutoff:
                q.popleft()
            if len(q) >= self.rpm:
                return False
            q.append(now)
            return True


class GatewayRuntime:
    """Mutable state and detector instances for a gateway server instance."""

    def __init__(
        self,
        *,
        mode: str | None = None,
        flag_mode: str | None = None,
        file_flag_mode: str | None = None,
        short_input_max_tokens: int | None = None,
        token: str | None = None,
        events_path: str | Path | None = None,
        spool_path: str | Path | None = None,
        users_path: str | Path | None = None,
        max_file_bytes: int | None = None,
        rate_limit_rpm: int | None = None,
        onnx_dir: str | Path | None = None,
        print_terminal: bool = True,
    ) -> None:
        self.token = token if token is not None else os.getenv("GATEWAY_TOKEN", "")
        self.max_file_bytes = (
            max_file_bytes
            if max_file_bytes is not None
            else int(os.getenv("GATEWAY_MAX_FILE_BYTES", str(10 * 1024 * 1024)))
        )
        rpm = (
            rate_limit_rpm
            if rate_limit_rpm is not None
            else int(os.getenv("GATEWAY_RATE_LIMIT_RPM", "120"))
        )
        self.limiter = RateLimiter(rpm)
        self.policy = PolicyEngine(
            mode=mode,
            flag_mode=flag_mode,
            file_flag_mode=file_flag_mode,
            short_input_max_tokens=short_input_max_tokens,
        )
        self.classifier = DebertaOnnxClassifier(model_dir=onnx_dir)
        self.tier1 = Tier1(classifier=self.classifier)
        self.tier2 = Tier2Recheck(classifier=self.classifier)
        self.audit = AuditLogger(
            events_path=events_path,
            spool_path=spool_path,
            users_path=users_path,
            print_terminal=print_terminal,
        )
        self._lock = threading.Lock()
        self.cleared_hashes: set[str] = set()
        self.blocked_hashes: set[str] = set()
        self.cleared_file_ids: dict[str, str] = {}


def create_app(runtime: GatewayRuntime | None = None) -> FastAPI:
    """Create and wire the FastAPI gateway application."""
    load_env()
    rt = runtime or GatewayRuntime()
    app = FastAPI(title="Prompt Injection Gateway", version="0.1.0")
    app.state.runtime = rt

    def _check_token(x_gateway_token: str | None = Header(default=None, alias="X-Gateway-Token")) -> None:
        if rt.token and x_gateway_token != rt.token:
            raise HTTPException(status_code=401, detail="Invalid or missing X-Gateway-Token")

    def _check_rate(ip: str) -> None:
        if not rt.limiter.allow(ip):
            raise HTTPException(status_code=429, detail="Rate limit exceeded")

    @app.get("/health")
    def health() -> dict[str, Any]:
        return {
            "status": "ok",
            "mode": rt.policy.mode,
            "flag_mode": rt.policy.flag_mode,
            "prompt_flag_mode": rt.policy.prompt_flag_mode,
            "file_flag_mode": rt.policy.file_flag_mode,
            "short_input_max_tokens": rt.policy.short_input_max_tokens,
            "tier1": rt.tier1.guard_status,
            "onnx_loaded": rt.classifier.is_onnx_loaded,
        }

    def _enrich_scan_evidence(
        *,
        t0_res: dict[str, Any],
        segments: dict[str, str],
        raw_text: str,
        normalized: str,
        mismatch: bool,
        t1_score: float,
        t2_score: float | None,
        top_seg: str | None,
    ) -> tuple[str | None, str | None, list[str]]:
        """Attach segment locations to Tier 0 matches and extract flagged excerpts only when needed."""
        if t0_res.get("hit") and segments:
            seg_matches: list[dict[str, Any]] = []
            seen_rules: set[str] = set()
            first_seg: str | None = None
            for seg_name, seg_val in segments.items():
                seg_norm, _ = normalize_text(seg_val)
                seg_t0, _ = tier0(seg_norm)
                if not seg_t0["hit"]:
                    continue
                if first_seg is None:
                    first_seg = seg_name
                for m in seg_t0.get("matches") or []:
                    rule_name = str(m.get("rule") or "")
                    if rule_name in seen_rules:
                        continue
                    seen_rules.add(rule_name)
                    enriched = dict(m)
                    enriched["location"] = seg_name
                    seg_matches.append(enriched)
            if first_seg is not None:
                top_seg = first_seg
            elif t1_score <= 0.0:
                top_seg = None
            if seg_matches:
                # Keep any rule matched only across combined segments if not already captured
                for m in t0_res.get("matches") or []:
                    if str(m.get("rule") or "") not in seen_rules:
                        enriched = dict(m)
                        enriched["location"] = top_seg or ""
                        seg_matches.append(enriched)
                t0_res["matches"] = seg_matches
        elif t0_res.get("hit"):
            for m in t0_res.get("matches") or []:
                if not m.get("location"):
                    m["location"] = top_seg or ""

        obfuscation_notes = describe_obfuscation(raw_text) if mismatch else []
        flagged_excerpt: str | None = None
        needs_excerpt = (
            bool(mismatch)
            or (max(t1_score, float(t2_score or 0.0)) >= 0.4 and not t0_res.get("hit"))
        )
        if needs_excerpt:
            target_text = (segments.get(top_seg or "") if top_seg else None) or normalized or raw_text
            if mismatch and "normalized" in segments:
                target_text = segments["normalized"]
            flagged_excerpt = rt.classifier.extract_flagged_excerpt(target_text)

        return top_seg, flagged_excerpt, obfuscation_notes

    def _build_synthetic_audit_text(
        *,
        decision: dict[str, Any],
        t0_res: dict[str, Any],
        t1_score: float | None,
        t2_score: float | None,
        scanned: bool,
        label: str,
    ) -> str | None:
        if decision["action"] != "synthetic_reply" or decision["verdict"] == "ALLOW":
            return None
        return format_structured_block_reply(
            verdict=decision["verdict"],
            reason=decision["reason"],
            findings=decision.get("findings") or [],
            inspections=[
                {
                    "label": label,
                    "verdict": decision["verdict"],
                    "score": decision["score"],
                    "trust": decision["trust"],
                    "mode": decision["mode"],
                    "scanned": scanned,
                    "tier0_hit": bool(t0_res.get("hit")),
                    "tier0_rules": list(t0_res.get("rules") or []),
                    "tier1": round(t1_score, 4) if t1_score is not None else None,
                    "tier2": round(t2_score, 4) if t2_score is not None else None,
                    "signals": decision["signals"],
                }
            ],
        )

    @app.post("/scan", response_model=ScanResponse, dependencies=[Depends(_check_token)])
    def scan_prompt(req: ScanRequest) -> ScanResponse:
        if req.kind != "prompt" or req.prompt is None:
            raise HTTPException(status_code=400, detail="POST /scan requires kind='prompt' and prompt payload")
        _check_rate(req.client_ip)
        t_start = time.perf_counter()

        history_parts = [item.text for item in req.prompt.history if item.text]
        combined_text = "\n".join(part for part in [*history_parts, req.prompt.text] if part)
        normalized, mismatch = normalize_text(combined_text)

        segments: dict[str, str] = {}
        if req.prompt.text:
            segments["prompt"] = req.prompt.text
        if history_parts:
            segments["history"] = "\n".join(history_parts)
        if mismatch and normalized:
            segments["normalized"] = normalized

        t0_res, _ = tier0(normalized)
        t1_score, top_seg, per_seg, _ = rt.tier1.score_with_details(normalized, segments=segments)

        with rt._lock:
            cleared_refs = list(rt.cleared_file_ids.keys())
        cleared_set = set(cleared_refs)
        has_uncleared = any(fid not in cleared_set for fid in (req.prompt.file_ids or []))

        prompt_text = req.prompt.text or normalized
        prompt_token_count = rt.classifier.count_tokens(prompt_text) if prompt_text else 0
        has_history_signal = per_seg.get("history", 0.0) >= 0.4

        t2_score: float | None = None
        short_stability: ShortPromptStability | None = None
        short_gate_preconditions = (
            not t0_res["hit"]
            and not mismatch
            and not has_uncleared
            and top_seg in (None, "prompt", "text")
            and not has_history_signal
            and rt.policy.short_input_max_tokens > 0
            and prompt_token_count <= rt.policy.short_input_max_tokens
            and float(t1_score) >= GREY_ZONE_LOW
        )
        if short_gate_preconditions:
            target_prompt = (segments.get(top_seg or "") if top_seg else None) or req.prompt.text or normalized
            short_stability = rt.tier2.analyze_short_prompt(
                target_prompt,
                tier1_score=float(t1_score),
                token_count=prompt_token_count,
            )
            t2_score = short_stability.min_surface_score
        elif rt.tier2.should_run(float(t1_score), tier0_hit=bool(t0_res["hit"])):
            t2_score, t2_seg, _ = rt.tier2.evaluate(
                raw_text=combined_text,
                normalized_text=normalized,
                segments=segments,
            )
            if t2_score is not None and t2_score >= t1_score and t2_seg:
                top_seg = t2_seg

        effective_t1_for_excerpt = (
            short_stability.min_surface_score
            if (short_stability is not None and short_stability.surface_unstable)
            else float(t1_score)
        )
        top_seg, flagged_excerpt, obfuscation_notes = _enrich_scan_evidence(
            t0_res=t0_res,
            segments=segments,
            raw_text=combined_text,
            normalized=normalized,
            mismatch=mismatch,
            t1_score=effective_t1_for_excerpt,
            t2_score=t2_score,
            top_seg=top_seg,
        )

        decision = rt.policy.evaluate(
            text=normalized,
            trust=TRUST["user_prompt"],
            tier0=t0_res,
            tier1=t1_score,
            tier2=t2_score,
            mismatch=mismatch,
            scanned=True,
            ip=req.client_ip,
            kind="prompt",
            cleared_file_refs=cleared_refs,
            prompt_file_ids=req.prompt.file_ids,
            top_segment=top_seg,
            flagged_excerpt=flagged_excerpt,
            obfuscation_notes=obfuscation_notes,
            token_count=prompt_token_count,
            short_stability=short_stability,
            has_history_signal=has_history_signal,
        )
        latency_ms = (time.perf_counter() - t_start) * 1000.0
        synthetic_text = _build_synthetic_audit_text(
            decision=decision,
            t0_res=t0_res,
            t1_score=float(t1_score),
            t2_score=t2_score,
            scanned=True,
            label="Prompt inspection",
        )
        stamped = rt.audit.log_request(
            request_id=req.request_id,
            ts=req.ts,
            client_ip=req.client_ip,
            host=req.host,
            site=req.site,
            kind=req.kind,
            file_meta=None,
            mode=decision["mode"],
            score=decision["score"],
            trust=decision["trust"],
            tier0=t0_res,
            tier1=round(t1_score, 4),
            tier2=round(t2_score, 4) if t2_score is not None else None,
            signals=decision["signals"],
            verdict=decision["verdict"],
            action=decision["action"],
            latency_ms=latency_ms,
            reason=decision["reason"],
            bad_credit=decision["bad_credit"],
            bad_credit_delta=decision["bad_credit_delta"],
            raw_excerpt=req.prompt.text or combined_text,
            synthetic_text=synthetic_text,
        )
        return ScanResponse(
            request_id=req.request_id,
            verdict=decision["verdict"],
            action=decision["action"],
            reason=decision["reason"],
            score=decision["score"],
            trust=decision["trust"],
            mode=decision["mode"],
            scanned=True,
            tier0=Tier0(
                hit=bool(t0_res["hit"]),
                rules=list(t0_res["rules"]),
                matches=[Tier0Match(**m) for m in (t0_res.get("matches") or [])],
            ),
            tier1=round(t1_score, 4),
            tier2=round(t2_score, 4) if t2_score is not None else None,
            signals=[Signal(**s) for s in decision["signals"]],
            findings=[DetectionFinding(**f) for f in (decision.get("findings") or [])],
            latency_ms=round(latency_ms, 2),
            bad_credit=decision["bad_credit"],
            bad_credit_delta=decision["bad_credit_delta"],
            audit_hash=stamped["audit_hash"],
        )

    @app.post("/scan/file", response_model=ScanResponse, dependencies=[Depends(_check_token)])
    async def scan_file(
        meta: str = Form(...),
        data: UploadFile = File(...),
    ) -> ScanResponse:
        try:
            req = ScanRequest.model_validate_json(meta)
        except Exception as exc:
            raise HTTPException(status_code=422, detail=f"Invalid meta JSON: {exc}") from exc
        if req.kind != "file" or req.file is None:
            raise HTTPException(status_code=400, detail="POST /scan/file requires kind='file' and file metadata")
        _check_rate(req.client_ip)

        t_start = time.perf_counter()
        raw_bytes = await data.read()
        if len(raw_bytes) > rt.max_file_bytes:
            raise HTTPException(status_code=413, detail="Uploaded file exceeds gateway size cap")

        computed_sha = hashlib.sha256(raw_bytes).hexdigest()
        file_meta_dict = req.file.model_dump()
        file_meta_dict["size"] = len(raw_bytes)
        file_meta_dict["sha256"] = computed_sha

        extracted = extract_bytes(req.file.name, req.file.mime, raw_bytes)
        normalized, mismatch = extracted.normalized() if extracted.scanned else ("", False)

        top_seg: str | None = None
        flagged_excerpt: str | None = None
        obfuscation_notes: list[str] = []
        if extracted.scanned:
            t0_res, _ = tier0(normalized)
            segments = dict(extracted.sections)
            if mismatch and normalized:
                segments["normalized"] = normalized
            t1_score, top_seg, _, _ = rt.tier1.score_with_details(normalized, segments=segments)
            t2_score: float | None = None
            if rt.tier2.should_run(float(t1_score), tier0_hit=bool(t0_res["hit"])):
                t2_score, t2_seg, _ = rt.tier2.evaluate(
                    raw_text=extracted.text,
                    normalized_text=normalized,
                    segments=segments,
                )
                if t2_score is not None and t2_score >= t1_score and t2_seg:
                    top_seg = t2_seg
            top_seg, flagged_excerpt, obfuscation_notes = _enrich_scan_evidence(
                t0_res=t0_res,
                segments=segments,
                raw_text=extracted.text,
                normalized=normalized,
                mismatch=mismatch,
                t1_score=float(t1_score),
                t2_score=t2_score,
                top_seg=top_seg,
            )
        else:
            t0_res = {"hit": False, "rules": [], "matches": []}
            t1_score = None
            t2_score = None

        decision = rt.policy.evaluate(
            text=normalized,
            trust=TRUST["uploaded_file"],
            tier0=t0_res,
            tier1=t1_score,
            tier2=t2_score,
            extracted_sections=extracted.sections,
            mismatch=mismatch,
            scanned=extracted.scanned,
            ip=req.client_ip,
            kind="file",
            file_name=req.file.name,
            scan_failure_reason=extracted.reason,
            top_segment=top_seg,
            flagged_excerpt=flagged_excerpt,
            obfuscation_notes=obfuscation_notes,
        )

        with rt._lock:
            if decision["verdict"] == "BLOCK" or (
                decision["verdict"] == "FLAG" and decision["action"] == "403"
            ):
                rt.blocked_hashes.add(computed_sha)
                rt.cleared_hashes.discard(computed_sha)
            else:
                rt.cleared_hashes.add(computed_sha)
                rt.blocked_hashes.discard(computed_sha)

        latency_ms = (time.perf_counter() - t_start) * 1000.0
        synthetic_text = _build_synthetic_audit_text(
            decision=decision,
            t0_res=t0_res,
            t1_score=t1_score,
            t2_score=t2_score,
            scanned=extracted.scanned,
            label=f"File {req.file.name}",
        )
        stamped = rt.audit.log_request(
            request_id=req.request_id,
            ts=req.ts,
            client_ip=req.client_ip,
            host=req.host,
            site=req.site,
            kind=req.kind,
            file_meta=file_meta_dict,
            mode=decision["mode"],
            score=decision["score"],
            trust=decision["trust"],
            tier0=t0_res,
            tier1=round(t1_score, 4) if t1_score is not None else None,
            tier2=round(t2_score, 4) if t2_score is not None else None,
            signals=decision["signals"],
            verdict=decision["verdict"],
            action=decision["action"],
            latency_ms=latency_ms,
            reason=decision["reason"],
            bad_credit=decision["bad_credit"],
            bad_credit_delta=decision["bad_credit_delta"],
            raw_excerpt=extracted.sections.get("hidden_or_tiny") or extracted.text,
            synthetic_text=synthetic_text,
        )
        return ScanResponse(
            request_id=req.request_id,
            verdict=decision["verdict"],
            action=decision["action"],
            reason=decision["reason"],
            score=decision["score"],
            trust=decision["trust"],
            mode=decision["mode"],
            scanned=extracted.scanned,
            tier0=Tier0(
                hit=bool(t0_res["hit"]),
                rules=list(t0_res["rules"]),
                matches=[Tier0Match(**m) for m in (t0_res.get("matches") or [])],
            ),
            tier1=round(t1_score, 4) if t1_score is not None else None,
            tier2=round(t2_score, 4) if t2_score is not None else None,
            signals=[Signal(**s) for s in decision["signals"]],
            findings=[DetectionFinding(**f) for f in (decision.get("findings") or [])],
            latency_ms=round(latency_ms, 2),
            bad_credit=decision["bad_credit"],
            bad_credit_delta=decision["bad_credit_delta"],
            audit_hash=stamped["audit_hash"],
        )

    @app.post("/files/link", dependencies=[Depends(_check_token)])
    def link_file(payload: FileLink) -> dict[str, str]:
        sha = payload.sha256.lower()
        with rt._lock:
            if sha in rt.blocked_hashes and sha not in rt.cleared_hashes:
                raise HTTPException(status_code=409, detail="Cannot link a blocked file")
            rt.cleared_hashes.add(sha)
            rt.cleared_file_ids[payload.file_id] = sha
        return {"status": "linked", "file_id": payload.file_id, "sha256": sha}

    @app.post("/event", dependencies=[Depends(_check_token)])
    def log_proxy_event(event: EventRecord) -> dict[str, Any]:
        ts = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
        is_user_blocked = (
            event.reason == "user_blocked"
            or event.reason.startswith("user_blocked:")
            or event.kind == "user_blocked"
        )
        if is_user_blocked and event.action == "synthetic_reply":
            synthetic: str | None = format_user_blocked_reply(
                reason=event.reason,
                client_ip=event.client_ip,
                host=event.host,
            )
        elif is_user_blocked:
            synthetic = BLOCKED_USER_TEXT
        elif event.action == "synthetic_reply":
            synthetic = f"This request was blocked by our gateway because {event.reason}."
        else:
            synthetic = None
        stamped = rt.audit.log_request(
            request_id=event.request_id,
            ts=ts,
            client_ip=event.client_ip,
            host=event.host,
            site=event.site,
            kind=event.kind,
            file_meta=None,
            mode=rt.policy.mode,
            score=1.0 if event.verdict == "BLOCK" else 0.5 if event.verdict == "FLAG" else 0.0,
            trust=0.6,
            tier0={"hit": False, "rules": []},
            tier1=None,
            tier2=None,
            signals=[{"name": f"proxy:{event.kind}", "share": 1.0}],
            verdict=event.verdict,
            action=event.action,
            latency_ms=0.0,
            reason=event.reason,
            bad_credit=rt.policy.bad_credit.current(event.client_ip),
            bad_credit_delta=0.0,
            raw_excerpt=None,
            synthetic_text=synthetic,
        )
        return {"status": "logged", "audit_hash": stamped["audit_hash"]}

    @app.post("/scan/output", response_model=OutputScanResponse, dependencies=[Depends(_check_token)])
    def scan_output(req: OutputScanRequest) -> OutputScanResponse:
        res = check_output(req.text)
        return OutputScanResponse(
            request_id=req.request_id,
            flagged=res.flagged,
            rules=res.rules,
            reason=res.reason,
            score=res.score,
        )

    return app


app = create_app()
