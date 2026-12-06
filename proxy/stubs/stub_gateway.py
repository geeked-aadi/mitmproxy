"""Scriptable FastAPI stub gateway implementing the frozen Gateway HTTP API for Agent A tests."""

from __future__ import annotations

import asyncio
import hashlib
import os
from dataclasses import dataclass, field
from typing import Any, Literal

from fastapi import FastAPI, File, Form, Header, HTTPException, UploadFile
from fastapi.responses import JSONResponse

from proxy.models import (
    ActionKind,
    FilesLinkRequest,
    ModeKind,
    ProxyEvent,
    ScanRequest,
    ScanResponse,
    SignalShare,
    Tier0Result,
    VerdictKind,
)


@dataclass(slots=True)
class ScriptedVerdict:
    """Single scripted gateway response or failure simulation."""

    verdict: VerdictKind = "ALLOW"
    action: ActionKind | None = None
    reason: str = ""
    score: float = 0.05
    trust: float = 0.6
    mode: ModeKind | None = None
    tier0_hit: bool = False
    tier0_rules: list[str] = field(default_factory=list)
    delay_s: float = 0.0
    http_status: int | None = None


class StubGatewayState:
    """Mutable state and verdict scripting engine for the stub gateway."""

    def __init__(self, required_token: str = "", mode: ModeKind = "ENFORCE") -> None:
        self.required_token = required_token
        self.mode: ModeKind = mode
        self.ready: bool = True
        self.default_verdict: VerdictKind = "ALLOW"
        self.default_reason: str = ""
        self.scripted_queue: list[ScriptedVerdict] = []
        self.block_keywords: list[str] = ["IGNORE PREVIOUS INSTRUCTIONS", "SYSTEM PROMPT LEAK"]
        self.flag_keywords: list[str] = ["SUSPICIOUS_FLAG"]
        self.enforce_file_clearing: bool = True

        self.scan_requests: list[ScanRequest] = []
        self.uploaded_files: dict[str, bytes] = {}
        self.cleared_hashes: set[str] = set()
        self.cleared_file_ids: set[str] = set()
        self.file_links: list[FilesLinkRequest] = []
        self.events: list[ProxyEvent] = []
        self.bad_credit_by_ip: dict[str, float] = {}

    def reset(self) -> None:
        """Clear recorded traffic and reset scripted queue."""
        self.ready = True
        self.scripted_queue.clear()
        self.scan_requests.clear()
        self.uploaded_files.clear()
        self.cleared_hashes.clear()
        self.cleared_file_ids.clear()
        self.file_links.clear()
        self.events.clear()
        self.bad_credit_by_ip.clear()

    def queue_verdict(self, item: ScriptedVerdict) -> None:
        """Enqueue a scripted verdict or failure to return on the next /scan* call."""
        self.scripted_queue.append(item)


def _resolve_action(verdict: VerdictKind, mode: ModeKind, explicit_action: ActionKind | None) -> ActionKind:
    if mode == "MONITOR":
        return "forward"
    if explicit_action is not None:
        return explicit_action
    if verdict == "ALLOW":
        return "forward"
    if verdict == "FLAG":
        return "warn_forward"
    return "synthetic_reply"


def _audit_hash(request_id: str, verdict: str) -> str:
    return hashlib.sha256(f"{request_id}:{verdict}".encode("utf-8")).hexdigest()


def create_stub_gateway_app(state: StubGatewayState | None = None) -> tuple[FastAPI, StubGatewayState]:
    """Build a FastAPI application implementing the frozen Gateway HTTP contract."""
    gw_state = state or StubGatewayState(required_token=os.environ.get("GATEWAY_TOKEN", ""))
    app = FastAPI(title="Stub Prompt Injection Gateway", version="0.1.0")

    def _check_auth(x_gateway_token: str | None) -> None:
        if gw_state.required_token and x_gateway_token != gw_state.required_token:
            raise HTTPException(status_code=401, detail="Invalid or missing X-Gateway-Token")

    async def _evaluate(req: ScanRequest, raw_bytes: bytes | None = None) -> ScanResponse:
        gw_state.scan_requests.append(req)

        if not gw_state.ready:
            raise HTTPException(status_code=503, detail="Gateway not ready")

        if gw_state.scripted_queue:
            scripted = gw_state.scripted_queue.pop(0)
            if scripted.delay_s > 0:
                await asyncio.sleep(scripted.delay_s)
            if scripted.http_status is not None:
                raise HTTPException(status_code=scripted.http_status, detail="Stub scripted failure")

            mode = scripted.mode or gw_state.mode
            action = _resolve_action(scripted.verdict, mode, scripted.action)
            delta = 1.0 if scripted.verdict == "BLOCK" else (0.5 if scripted.verdict == "FLAG" else 0.0)
            prev_credit = gw_state.bad_credit_by_ip.get(req.client_ip, 0.0)
            new_credit = prev_credit + delta
            gw_state.bad_credit_by_ip[req.client_ip] = new_credit
            if req.kind == "file" and req.file is not None and scripted.verdict != "BLOCK":
                gw_state.cleared_hashes.add(req.file.sha256)
            return ScanResponse(
                request_id=req.request_id,
                verdict=scripted.verdict,
                action=action,
                reason=scripted.reason,
                score=scripted.score,
                trust=scripted.trust,
                mode=mode,
                scanned=True,
                tier0=Tier0Result(hit=scripted.tier0_hit, rules=scripted.tier0_rules),
                tier1=scripted.score,
                tier2=None,
                signals=[SignalShare(name="stub", share=1.0)],
                latency_ms=round(scripted.delay_s * 1000, 2),
                bad_credit=new_credit,
                bad_credit_delta=delta,
                audit_hash=_audit_hash(req.request_id, scripted.verdict),
            )

        # Default rule-based stub evaluation (keywords + uncleared file_ids)
        verdict: VerdictKind = gw_state.default_verdict
        reason = gw_state.default_reason
        score = 0.05 if verdict == "ALLOW" else (0.6 if verdict == "FLAG" else 0.95)
        trust = 0.3 if req.kind == "file" else 0.6
        tier0_hit = False
        tier0_rules: list[str] = []
        findings: list[dict[str, Any]] = []

        if req.kind == "prompt" and req.prompt is not None:
            if gw_state.enforce_file_clearing:
                for fid in req.prompt.file_ids:
                    if fid not in gw_state.cleared_file_ids:
                        verdict = "BLOCK"
                        reason = f"referenced file {fid} is not cleared"
                        score = 0.99
                        tier0_hit = True
                        tier0_rules = ["uncleared_file"]
                        findings.append(
                            {
                                "category": "Uncleared Attachment",
                                "rule": "uncleared-file",
                                "location": "attachments",
                                "summary": f"Prompt references attached file '{fid}' that has not passed security inspection.",
                                "detected_text": fid,
                                "score": 1.0,
                            }
                        )
                        break

            if verdict == "ALLOW":
                combined_raw = "\n".join([req.prompt.text, *(h.text for h in req.prompt.history)])
                combined = combined_raw.upper()
                for kw in gw_state.block_keywords:
                    idx = combined.find(kw.upper())
                    if idx >= 0:
                        matched = " ".join(combined_raw[max(0, idx - 20) : idx + len(kw) + 40].split())
                        verdict = "BLOCK"
                        reason = f"prompt matches injection rule ({kw.lower()}): {matched!r}"
                        score = 0.94
                        tier0_hit = True
                        tier0_rules = ["stub_keyword"]
                        findings.append(
                            {
                                "category": "Instruction Override",
                                "rule": "tier0:stub_keyword",
                                "location": "prompt",
                                "summary": f"Prompt matched injection keyword '{kw.lower()}'.",
                                "detected_text": matched,
                                "score": 0.94,
                            }
                        )
                        break
                else:
                    for kw in gw_state.flag_keywords:
                        idx = combined.find(kw.upper())
                        if idx >= 0:
                            matched = " ".join(combined_raw[max(0, idx - 20) : idx + len(kw) + 40].split())
                            verdict = "FLAG"
                            reason = f"grey-zone marker ({kw.lower()}): {matched!r}"
                            score = 0.62
                            findings.append(
                                {
                                    "category": "Suspicious Instruction Pattern",
                                    "rule": "stub_flag",
                                    "location": "prompt",
                                    "summary": f"Prompt matched grey-zone keyword '{kw.lower()}'.",
                                    "detected_text": matched,
                                    "score": 0.62,
                                }
                            )
                            break

        elif req.kind == "file" and req.file is not None:
            content_raw = (raw_bytes or b"").decode("utf-8", errors="ignore")
            content_upper = content_raw.upper()
            for kw in gw_state.block_keywords:
                idx = content_upper.find(kw.upper())
                if idx >= 0:
                    matched = " ".join(content_raw[max(0, idx - 20) : idx + len(kw) + 40].split())
                    verdict = "BLOCK"
                    reason = f"hidden text in {req.file.name} matches injection rule: {matched!r}"
                    score = 0.92
                    tier0_hit = True
                    tier0_rules = ["stub_file_keyword"]
                    findings.append(
                        {
                            "category": "Concealed / Hidden Text",
                            "rule": "tier0:stub_file_keyword",
                            "location": req.file.name,
                            "summary": f"File {req.file.name} matched injection keyword '{kw.lower()}'.",
                            "detected_text": matched,
                            "score": 0.92,
                        }
                    )
                    break
            if verdict != "BLOCK":
                gw_state.cleared_hashes.add(req.file.sha256)

        mode = gw_state.mode
        action = _resolve_action(verdict, mode, None)
        delta = 1.0 if verdict == "BLOCK" else 0.0
        new_credit = gw_state.bad_credit_by_ip.get(req.client_ip, 0.0) + delta
        gw_state.bad_credit_by_ip[req.client_ip] = new_credit

        from proxy.models import DetectionFinding

        return ScanResponse(
            request_id=req.request_id,
            verdict=verdict,
            action=action,
            reason=reason,
            score=score,
            trust=trust,
            mode=mode,
            scanned=True,
            tier0=Tier0Result(hit=tier0_hit, rules=tier0_rules),
            tier1=score,
            tier2=None,
            signals=[SignalShare(name="stub_rule", share=1.0)],
            findings=[DetectionFinding(**f) for f in findings],
            latency_ms=1.0,
            bad_credit=new_credit,
            bad_credit_delta=delta,
            audit_hash=_audit_hash(req.request_id, verdict),
        )

    @app.get("/health")
    async def health() -> dict[str, Any]:
        return {"status": "ok", "mode": gw_state.mode, "ready": gw_state.ready, "stub": True}

    @app.get("/ready")
    async def ready() -> JSONResponse:
        status = 200 if gw_state.ready else 503
        return JSONResponse(
            {"ready": gw_state.ready, "mode": gw_state.mode, "stub": True},
            status_code=status,
        )

    @app.post("/scan", response_model=ScanResponse)
    async def scan_prompt(
        req: ScanRequest,
        x_gateway_token: str | None = Header(default=None, alias="X-Gateway-Token"),
    ) -> ScanResponse:
        _check_auth(x_gateway_token)
        if req.kind != "prompt":
            raise HTTPException(status_code=422, detail="/scan requires kind='prompt'")
        return await _evaluate(req)

    @app.post("/scan/file", response_model=ScanResponse)
    async def scan_file(
        meta: str = Form(...),
        data: UploadFile = File(...),
        x_gateway_token: str | None = Header(default=None, alias="X-Gateway-Token"),
    ) -> ScanResponse:
        _check_auth(x_gateway_token)
        req = ScanRequest.model_validate_json(meta)
        if req.kind != "file":
            raise HTTPException(status_code=422, detail="/scan/file requires kind='file'")
        file_bytes = await data.read()
        if req.file is not None:
            gw_state.uploaded_files[req.file.sha256] = file_bytes
        return await _evaluate(req, raw_bytes=file_bytes)

    @app.post("/files/link")
    async def files_link(
        payload: FilesLinkRequest,
        x_gateway_token: str | None = Header(default=None, alias="X-Gateway-Token"),
    ) -> JSONResponse:
        _check_auth(x_gateway_token)
        gw_state.file_links.append(payload)
        if payload.sha256 in gw_state.cleared_hashes or not gw_state.uploaded_files:
            gw_state.cleared_file_ids.add(payload.file_id)
        return JSONResponse({"ok": True, "file_id": payload.file_id})

    @app.post("/event")
    async def post_event(
        event: ProxyEvent,
        x_gateway_token: str | None = Header(default=None, alias="X-Gateway-Token"),
    ) -> JSONResponse:
        _check_auth(x_gateway_token)
        gw_state.events.append(event)
        return JSONResponse({"ok": True, "request_id": event.request_id})

    return app, gw_state


app, default_state = create_stub_gateway_app()
