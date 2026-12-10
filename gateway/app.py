"""FastAPI gateway implementing the frozen HTTP contract (127.0.0.1:8787).

Two execution paths share one HTTP contract:

* **inline** (default, and what the frozen tests exercise): the classifier owned by
  this process scores Tier 1/2 directly. Constructed by ``GatewayRuntime()`` with no
  extra arguments.
* **engine** (Server Edition): a :class:`gateway.detection.DetectionEngine` backed by
  the process-wide batching :class:`~gateway.inference.service.InferenceService`
  handles extraction, windowing and Tier 0/1/2. Selected by passing ``engine=``.
  ``gateway/serve.py`` builds it from ``gateway.yaml``.

Both paths emit the same :class:`~gateway.models.schemas.ScanResponse`, stamp the same
hash-chained audit record, and enforce the same body/file caps, token and rate limit.
"""

from __future__ import annotations

import asyncio
import hashlib
import os
import threading
import time
from collections import defaultdict, deque
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from fastapi import Depends, FastAPI, File, Form, Header, HTTPException, UploadFile
from fastapi.responses import JSONResponse

from gateway.audit import BLOCKED_USER_TEXT, AuditLogger
from gateway.config import DEFAULT_CONFIG_PATH, GatewayConfig, load_config
from gateway.deberta import DebertaOnnxClassifier
from gateway.dpdp_placeholders import (
    sanitize_dpdp_placeholders_for_scoring,
    sanitize_segments_for_scoring,
)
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

DEFAULT_MAX_BODY_BYTES = 1 * 1024 * 1024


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
    """Mutable state and detector instances for a gateway server instance.

    ``engine`` is optional. When supplied it replaces the inline Tier 1/2 path; the
    routes still honour the same contract. ``config`` is only used to derive caps and
    the audit sink when explicit arguments are not given, so existing callers that
    pass individual kwargs behave exactly as before.
    """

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
        max_body_bytes: int | None = None,
        rate_limit_rpm: int | None = None,
        onnx_dir: str | Path | None = None,
        print_terminal: bool = True,
        config: GatewayConfig | None = None,
        engine: Any | None = None,
        heartbeat: Any | None = None,
    ) -> None:
        self.config = config
        self.heartbeat = heartbeat
        audit_cfg = config.audit if config is not None else None
        server_cfg = config.server if config is not None else None

        if token is not None:
            self.token = token
        elif server_cfg is not None and server_cfg.token:
            self.token = server_cfg.token
        else:
            self.token = os.getenv("GATEWAY_TOKEN", "")

        if max_file_bytes is not None:
            self.max_file_bytes = max_file_bytes
        elif server_cfg is not None:
            self.max_file_bytes = server_cfg.max_file_bytes
        else:
            self.max_file_bytes = int(os.getenv("GATEWAY_MAX_FILE_BYTES", str(10 * 1024 * 1024)))

        if max_body_bytes is not None:
            self.max_body_bytes = max_body_bytes
        elif server_cfg is not None:
            self.max_body_bytes = server_cfg.max_body_bytes
        else:
            self.max_body_bytes = int(os.getenv("GATEWAY_MAX_BODY_BYTES", str(DEFAULT_MAX_BODY_BYTES)))

        if rate_limit_rpm is not None:
            rpm = rate_limit_rpm
        elif server_cfg is not None:
            rpm = server_cfg.rate_limit_rpm
        else:
            rpm = int(os.getenv("GATEWAY_RATE_LIMIT_RPM", "120"))
        self.limiter = RateLimiter(rpm)

        self.engine = engine
        if engine is not None:
            self.policy = engine.policy
        else:
            self.policy = PolicyEngine(
                mode=mode,
                flag_mode=flag_mode,
                file_flag_mode=file_flag_mode,
                short_input_max_tokens=short_input_max_tokens,
            )

        self.classifier = engine.classifier if engine is not None else DebertaOnnxClassifier(model_dir=onnx_dir)
        self.tier1 = Tier1(classifier=self.classifier)
        self.tier2 = engine.tier2 if engine is not None else Tier2Recheck(classifier=self.classifier)

        self.audit = AuditLogger(
            events_path=events_path
            if events_path is not None
            else (audit_cfg.events_file if audit_cfg is not None else None),
            spool_path=spool_path
            if spool_path is not None
            else (audit_cfg.spool_file if audit_cfg is not None else None),
            users_path=users_path
            if users_path is not None
            else (audit_cfg.users_file if audit_cfg is not None else None),
            print_terminal=print_terminal,
            manifest_path=audit_cfg.manifest_file if audit_cfg is not None else None,
            fsync=audit_cfg.fsync if audit_cfg is not None else "interval",
            fsync_interval_ms=audit_cfg.fsync_interval_ms if audit_cfg is not None else 1000,
            rotate_max_bytes=audit_cfg.rotate_max_bytes if audit_cfg is not None else 64 * 1024 * 1024,
            rotate_max_records=audit_cfg.rotate_max_records if audit_cfg is not None else 200_000,
            async_write=audit_cfg.async_write if audit_cfg is not None else False,
            queue_max=audit_cfg.queue_max if audit_cfg is not None else 10_000,
            enqueue_timeout_s=audit_cfg.enqueue_timeout_s if audit_cfg is not None else 2.0,
        )
        self._lock = threading.Lock()
        self.cleared_hashes: set[str] = set()
        self.blocked_hashes: set[str] = set()
        self.cleared_file_ids: dict[str, str] = {}

    # -- shared helpers -----------------------------------------------------
    def cleared_file_refs(self) -> list[str]:
        with self._lock:
            return list(self.cleared_file_ids.keys())

    def stats(self) -> dict[str, Any]:
        out: dict[str, Any] = {"audit": self.audit.stats()}
        if self.engine is not None:
            out["detection"] = self.engine.stats()
        return out

    def close(self) -> None:
        """Stop background writers. Safe to call more than once."""
        if self.heartbeat is not None and hasattr(self.heartbeat, "stop"):
            try:
                self.heartbeat.stop()
            except Exception:  # noqa: BLE001 - shutdown must not raise
                pass
        if self.engine is not None:
            inference = getattr(self.engine, "inference", None)
            if inference is not None and hasattr(inference, "stop"):
                try:
                    inference.stop()
                except Exception:  # noqa: BLE001 - shutdown must not raise
                    pass
            classifier = getattr(self.engine, "classifier", None)
            if classifier is not None and hasattr(classifier, "close"):
                try:
                    classifier.close()
                except Exception:  # noqa: BLE001
                    pass
        try:
            self.audit.flush()
        except Exception:  # noqa: BLE001
            pass
        self.audit.close()


def _synthetic_text_from_decision(decision: dict[str, Any], *, t0_res: dict[str, Any], scanned: bool, label: str) -> str | None:
    """Structured synthetic reply for the audit log (shared by both paths)."""
    if decision["action"] != "synthetic_reply" or decision["verdict"] == "ALLOW":
        return None
    tier1 = decision.get("tier1")
    tier2 = decision.get("tier2")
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
                "tier1": round(float(tier1), 4) if isinstance(tier1, (int, float)) else None,
                "tier2": round(float(tier2), 4) if isinstance(tier2, (int, float)) else None,
                "signals": decision["signals"],
            }
        ],
    )


def _default_runtime_from_env() -> GatewayRuntime:
    """Build Server Edition runtime when gateway.yaml is configured, else inline runtime."""
    env_cfg = (
        os.environ.get("GATEWAY_CONFIG", "").strip()
        or os.environ.get("GATEWAY_CONFIG_PATH", "").strip()
    )
    if env_cfg or DEFAULT_CONFIG_PATH.is_file():
        from gateway.serve import build_heartbeat, build_runtime

        config = load_config(env_cfg or None, required=True)
        rt, _ = build_runtime(config)
        rt.heartbeat = build_heartbeat(rt, config)
        return rt
    return GatewayRuntime()


def create_app(runtime: GatewayRuntime | None = None) -> FastAPI:
    """Create and wire the FastAPI gateway application."""
    load_env()
    rt = runtime or _default_runtime_from_env()

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        engine = rt.engine
        if engine is not None:
            inference = getattr(engine, "inference", None)
            if inference is not None and hasattr(inference, "start_async"):
                inference.start_async()
        if rt.heartbeat is not None and hasattr(rt.heartbeat, "start"):
            rt.heartbeat.start()
        try:
            yield
        finally:
            await asyncio.to_thread(rt.close)

    app = FastAPI(title="Prompt Injection Gateway", version="0.1.0", lifespan=lifespan)
    app.state.runtime = rt

    @app.middleware("http")
    async def _cap_body(request, call_next):
        # /scan/file has its own (larger) cap applied while streaming; every other route
        # must respect the JSON body cap so a single request cannot exhaust memory.
        if request.url.path != "/scan/file":
            declared = request.headers.get("content-length")
            if declared and declared.isdigit() and int(declared) > rt.max_body_bytes:
                return JSONResponse(
                    status_code=413,
                    content={"detail": f"Request body exceeds {rt.max_body_bytes} byte cap"},
                )
            if not declared and request.method in ("POST", "PUT", "PATCH"):
                body = await request.body()
                if len(body) > rt.max_body_bytes:
                    return JSONResponse(
                        status_code=413,
                        content={"detail": f"Request body exceeds {rt.max_body_bytes} byte cap"},
                    )
        return await call_next(request)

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

    @app.get("/ready")
    def ready() -> JSONResponse:
        """Readiness for the load balancer / panel: is inference actually able to serve?"""
        engine = rt.engine
        if engine is None:
            body: dict[str, Any] = {
                "ready": bool(rt.classifier.is_onnx_loaded),
                "path": "inline",
                "onnx_loaded": rt.classifier.is_onnx_loaded,
            }
            return JSONResponse(status_code=200 if body["ready"] else 503, content=body)
        inference = getattr(engine, "inference", None)
        info = inference.info() if inference is not None and hasattr(inference, "info") else {}
        is_ready = bool(inference.ready()) if inference is not None and hasattr(inference, "ready") else False
        body = {
            "ready": is_ready,
            "path": "engine",
            "provider": info.get("provider"),
            "fp16": info.get("fp16"),
            "degraded": bool(info.get("degraded")),
            "fallback_reason": info.get("fallback_reason") or "",
            "model_version": info.get("model_version"),
            "queue_depth": info.get("queue_depth"),
            "queue_max": info.get("queue_max"),
            "uptime_s": info.get("uptime_s"),
        }
        return JSONResponse(status_code=200 if is_ready else 503, content=body)

    @app.get("/stats", dependencies=[Depends(_check_token)])
    def stats() -> dict[str, Any]:
        return rt.stats()

    @app.get("/clients/last_seen", dependencies=[Depends(_check_token)])
    def clients_last_seen(ip: str | None = None, device: str | None = None) -> dict[str, Any]:
        """Return whether a client IP or device_id was recently seen by the gateway."""
        tracker: dict[str, dict[str, Any]] = getattr(app.state, "client_last_seen", {})
        entry: dict[str, Any] | None = None
        if device:
            entry = tracker.get(f"device:{device}")
        if entry is None and ip:
            entry = tracker.get(f"ip:{ip}")
        if entry is None:
            return {"seen": False, "seconds_ago": None, "user": None, "host": None}
        seconds_ago = max(0, int(time.time() - float(entry.get("ts", 0.0))))
        return {
            "seen": True,
            "seconds_ago": seconds_ago,
            "user": entry.get("user"),
            "host": entry.get("host"),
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

    # -- engine path --------------------------------------------------------
    def _engine_scan_response(result: Any, *, file_meta: dict[str, Any] | None, req: ScanRequest) -> ScanResponse:
        detail = getattr(result, "tier1_detail", None)
        detail_dict = detail.model_dump() if hasattr(detail, "model_dump") else (dict(detail) if isinstance(detail, dict) else None)
        decision = {
            "verdict": result.verdict,
            "action": result.action,
            "reason": result.reason,
            "score": result.score,
            "trust": result.trust,
            "mode": result.mode,
            "signals": [s.model_dump() if hasattr(s, "model_dump") else dict(s) for s in result.signals],
            "findings": [f.model_dump() if hasattr(f, "model_dump") else dict(f) for f in result.findings],
            "tier1": result.tier1,
            "tier2": result.tier2,
            "bad_credit": result.bad_credit,
            "bad_credit_delta": result.bad_credit_delta,
        }
        t0_res = result.tier0.model_dump() if hasattr(result.tier0, "model_dump") else dict(result.tier0)
        synthetic = _synthetic_text_from_decision(
            decision,
            t0_res=t0_res,
            scanned=bool(result.scanned),
            label=f"File {req.file.name}" if req.kind == "file" and req.file else "Prompt inspection",
        )
        raw_excerpt = None
        if req.kind == "prompt" and req.prompt is not None:
            raw_excerpt = req.prompt.text
        stamped = rt.audit.log_request(
            request_id=req.request_id,
            ts=req.ts,
            client_ip=req.client_ip,
            host=req.host,
            site=req.site,
            kind=req.kind,
            file_meta=file_meta,
            mode=result.mode,
            score=result.score,
            trust=result.trust,
            tier0=t0_res,
            tier1=result.tier1,
            tier2=result.tier2,
            signals=decision["signals"],
            verdict=result.verdict,
            action=result.action,
            latency_ms=result.latency_ms,
            reason=result.reason,
            bad_credit=result.bad_credit,
            bad_credit_delta=result.bad_credit_delta,
            raw_excerpt=raw_excerpt,
            synthetic_text=synthetic,
            flags=list(result.flags),
            degraded=bool(result.degraded),
            partially_scanned=bool(result.partially_scanned),
            tier1_detail=detail_dict,
        )
        return ScanResponse(
            request_id=result.request_id,
            verdict=result.verdict,
            action=result.action,
            reason=result.reason,
            score=result.score,
            trust=result.trust,
            mode=result.mode,
            scanned=result.scanned,
            tier0=Tier0(
                hit=bool(result.tier0.hit),
                rules=list(result.tier0.rules),
                matches=list(result.tier0.matches),
            ),
            tier1=result.tier1,
            tier2=result.tier2,
            signals=[Signal(**s) for s in decision["signals"]],
            findings=[DetectionFinding(**f) for f in decision["findings"]],
            latency_ms=result.latency_ms,
            bad_credit=result.bad_credit,
            bad_credit_delta=result.bad_credit_delta,
            audit_hash=stamped["audit_hash"],
            flags=list(result.flags),
            degraded=bool(result.degraded),
            partially_scanned=bool(result.partially_scanned),
            tier1_detail=detail_dict,
        )

    # -- inline prompt path (frozen behaviour) ------------------------------
    def _scan_prompt_inline(req: ScanRequest) -> ScanResponse:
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
        scoring_segments = sanitize_segments_for_scoring(segments)
        scoring_normalized = sanitize_dpdp_placeholders_for_scoring(normalized)
        t1_score, top_seg, per_seg, _ = rt.tier1.score_with_details(
            scoring_normalized,
            segments=scoring_segments,
        )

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
            target_prompt = (scoring_segments.get(top_seg or "") if top_seg else None) or sanitize_dpdp_placeholders_for_scoring(req.prompt.text or normalized)
            short_stability = rt.tier2.analyze_short_prompt(
                target_prompt,
                tier1_score=float(t1_score),
                token_count=prompt_token_count,
            )
            t2_score = short_stability.min_surface_score
        elif rt.tier2.should_run(float(t1_score), tier0_hit=bool(t0_res["hit"])):
            t2_score, t2_seg, _ = rt.tier2.evaluate(
                raw_text=sanitize_dpdp_placeholders_for_scoring(combined_text),
                normalized_text=scoring_normalized,
                segments=scoring_segments,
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
        synthetic_text = _synthetic_text_from_decision(
            {**decision, "tier1": float(t1_score), "tier2": t2_score},
            t0_res=t0_res,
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

    # -- inline file path (frozen behaviour) --------------------------------
    def _scan_file_inline(req: ScanRequest, raw_bytes: bytes) -> ScanResponse:
        t_start = time.perf_counter()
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
            scoring_segments = sanitize_segments_for_scoring(segments)
            scoring_normalized = sanitize_dpdp_placeholders_for_scoring(normalized)
            t1_score, top_seg, _, _ = rt.tier1.score_with_details(
                scoring_normalized,
                segments=scoring_segments,
            )
            t2_score: float | None = None
            if rt.tier2.should_run(float(t1_score), tier0_hit=bool(t0_res["hit"])):
                t2_score, t2_seg, _ = rt.tier2.evaluate(
                    raw_text=sanitize_dpdp_placeholders_for_scoring(extracted.text),
                    normalized_text=scoring_normalized,
                    segments=scoring_segments,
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
        synthetic_text = _synthetic_text_from_decision(
            {**decision, "tier1": t1_score, "tier2": t2_score},
            t0_res=t0_res,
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

    def _require_ready() -> None:
        if rt.engine is None:
            return
        inference = getattr(rt.engine, "inference", None)
        if inference is not None and hasattr(inference, "ready") and not inference.ready():
            raise HTTPException(status_code=503, detail="Gateway inference service not ready")

    # -- routes -------------------------------------------------------------
    @app.post("/scan", response_model=ScanResponse, dependencies=[Depends(_check_token)])
    async def scan_prompt(req: ScanRequest) -> ScanResponse:
        if req.kind != "prompt" or req.prompt is None:
            raise HTTPException(status_code=400, detail="POST /scan requires kind='prompt' and prompt payload")
        _require_ready()
        _check_rate(req.client_ip)
        if rt.engine is not None:
            result = await rt.engine.scan(req, cleared_file_refs=rt.cleared_file_refs())
            return _engine_scan_response(result, file_meta=None, req=req)
        return await asyncio.to_thread(_scan_prompt_inline, req)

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
        _require_ready()
        _check_rate(req.client_ip)

        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = await data.read(65536)
            if not chunk:
                break
            total += len(chunk)
            if total > rt.max_file_bytes:
                raise HTTPException(status_code=413, detail="Uploaded file exceeds gateway size cap")
            chunks.append(chunk)
        raw_bytes = b"".join(chunks)

        if rt.engine is not None:
            result = await rt.engine.scan(req, content=raw_bytes, cleared_file_refs=rt.cleared_file_refs())
            file_meta = req.file.model_dump()
            file_meta["size"] = len(raw_bytes)
            file_meta["sha256"] = hashlib.sha256(raw_bytes).hexdigest()
            sha = file_meta["sha256"]
            with rt._lock:
                if result.verdict == "BLOCK" or (result.verdict == "FLAG" and result.action == "403"):
                    rt.blocked_hashes.add(sha)
                    rt.cleared_hashes.discard(sha)
                else:
                    rt.cleared_hashes.add(sha)
                    rt.blocked_hashes.discard(sha)
            return _engine_scan_response(result, file_meta=file_meta, req=req)

        return await asyncio.to_thread(_scan_file_inline, req, raw_bytes)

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
