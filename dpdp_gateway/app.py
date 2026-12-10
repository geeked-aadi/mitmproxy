"""FastAPI DPDP Privacy Layer Gateway (127.0.0.1:8788)."""

from __future__ import annotations

import asyncio
import base64
import logging
import os
import time
from contextlib import asynccontextmanager
from typing import Any

from fastapi import Depends, FastAPI, File, Form, Header, HTTPException, UploadFile

from shared.env import load_env
from dpdp_gateway.audit import DPDPAuditLogger
from dpdp_gateway.engine import DPDPEngine, build_dpdp_reason
from dpdp_gateway.file_masker import mask_file_bytes
from dpdp_gateway.schemas import (
    DPDPConfigState,
    DPDPConfigUpdate,
    DPDPEventPayload,
    DPDPMaskRequest,
    DPDPMaskResponse,
    DPDPScanRequest,
    DPDPScanResponse,
)
from dpdp_gateway.settings_sync import DPDPSettingsStore

logger = logging.getLogger("dpdp_gateway.app")


class DPDPRuntime:
    """Mutable runtime holding detection engine, live toggle store, and audit logger."""

    def __init__(
        self,
        *,
        token: str | None = None,
        load_gliner: bool = True,
        supabase_url: str | None = None,
        supabase_key: str | None = None,
        events_path: str | None = None,
        settings_cache_path: str | None = None,
    ) -> None:
        load_env()
        self.token = (
            token
            if token is not None
            else (os.getenv("DPDP_GATEWAY_TOKEN") or os.getenv("GATEWAY_TOKEN") or "")
        )
        sb_url = supabase_url if supabase_url is not None else os.getenv("SUPABASE_URL", "")
        sb_key = (
            supabase_key
            if supabase_key is not None
            else (os.getenv("SUPABASE_SERVICE_KEY") or os.getenv("SUPABASE_KEY") or "")
        )

        self.engine = DPDPEngine(load_gliner=load_gliner)
        self.settings = DPDPSettingsStore(
            supabase_url=sb_url,
            supabase_key=sb_key,
            cache_path=settings_cache_path,
        )
        self.audit = DPDPAuditLogger(
            events_path=events_path,
            supabase_url=sb_url,
            supabase_key=sb_key,
        )

    def start(self) -> None:
        self.settings.start()

    def close(self) -> None:
        self.settings.stop()
        self.audit.close()


def create_app(runtime: DPDPRuntime | None = None) -> FastAPI:
    rt = runtime or DPDPRuntime()

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        rt.start()
        try:
            yield
        finally:
            await asyncio.to_thread(rt.close)

    app = FastAPI(title="DPDP Privacy Layer Gateway", version="1.0.0", lifespan=lifespan)
    app.state.runtime = rt

    def _check_token(x_gateway_token: str | None = Header(default=None, alias="X-Gateway-Token")) -> None:
        if rt.token and x_gateway_token != rt.token:
            raise HTTPException(status_code=401, detail="Invalid or missing X-Gateway-Token")

    @app.get("/health")
    def health() -> dict[str, Any]:
        cfg = rt.settings.get()
        return {
            "status": "ok" if rt.engine.presidio_ready else "degraded",
            "presidio_ready": rt.engine.presidio_ready,
            "gliner_ready": rt.engine.gliner_ready,
            "dpdp_enabled": cfg.dpdp_enabled,
            "dpdp_mask_mode": cfg.dpdp_mask_mode,
        }

    @app.get("/ready")
    def ready() -> dict[str, Any]:
        if not rt.engine.presidio_ready:
            raise HTTPException(status_code=503, detail="DPDP Presidio engine not ready")
        cfg = rt.settings.get()
        return {
            "ready": True,
            "presidio_ready": rt.engine.presidio_ready,
            "gliner_ready": rt.engine.gliner_ready,
            "dpdp_enabled": cfg.dpdp_enabled,
            "dpdp_mask_mode": cfg.dpdp_mask_mode,
        }

    @app.get("/dpdp/config", response_model=DPDPConfigState, dependencies=[Depends(_check_token)])
    def get_config() -> DPDPConfigState:
        return rt.settings.get()

    @app.post("/dpdp/config", response_model=DPDPConfigState, dependencies=[Depends(_check_token)])
    def update_config(body: DPDPConfigUpdate) -> DPDPConfigState:
        return rt.settings.update_local(
            dpdp_enabled=body.dpdp_enabled,
            dpdp_mask_mode=body.dpdp_mask_mode,
            source="api",
        )

    @app.post("/dpdp/scan", response_model=DPDPScanResponse, dependencies=[Depends(_check_token)])
    async def scan_prompt(req: DPDPScanRequest) -> DPDPScanResponse:
        t0 = time.perf_counter()
        cfg = rt.settings.get()
        mask_mode = req.mask_mode or cfg.dpdp_mask_mode
        if not cfg.dpdp_enabled or not req.text.strip():
            return DPDPScanResponse(
                request_id=req.request_id,
                dpdp_enabled=cfg.dpdp_enabled,
                has_pii=False,
                mask_mode=mask_mode,
                latency_ms=round((time.perf_counter() - t0) * 1000.0, 2),
            )

        summaries, counts, masked_text = await asyncio.to_thread(
            rt.engine.scan_with_preview,
            req.text,
            mask_mode=mask_mode,
        )
        latency = round((time.perf_counter() - t0) * 1000.0, 2)
        reason = build_dpdp_reason(counts, scope="prompt") if summaries else ""
        return DPDPScanResponse(
            request_id=req.request_id,
            dpdp_enabled=True,
            has_pii=bool(summaries),
            total_entities=len(summaries),
            entity_counts=counts,
            entities=summaries,
            masked_text=masked_text if summaries else "",
            mask_mode=mask_mode,
            reason=reason,
            latency_ms=latency,
        )

    @app.post("/dpdp/scan/file", response_model=DPDPScanResponse, dependencies=[Depends(_check_token)])
    async def scan_file(
        meta: str = Form(...),
        data: UploadFile = File(...),
    ) -> DPDPScanResponse:
        t0 = time.perf_counter()
        try:
            meta_obj = DPDPScanRequest.model_validate_json(meta)
        except Exception:
            import json

            raw_meta = json.loads(meta)
            meta_obj = DPDPScanRequest(
                request_id=str(raw_meta.get("request_id") or "file-scan"),
                client_ip=str(raw_meta.get("client_ip") or "0.0.0.0"),
                host=str(raw_meta.get("host") or ""),
                site=str(raw_meta.get("site") or "api"),
                text=str(raw_meta.get("file_name") or raw_meta.get("name") or "upload.bin"),
            )

        cfg = rt.settings.get()
        mask_mode = meta_obj.mask_mode or cfg.dpdp_mask_mode
        raw_bytes = await data.read()
        filename = data.filename or meta_obj.text or "upload.bin"
        mime = data.content_type or "application/octet-stream"

        if not cfg.dpdp_enabled or not raw_bytes:
            return DPDPScanResponse(
                request_id=meta_obj.request_id,
                dpdp_enabled=cfg.dpdp_enabled,
                has_pii=False,
                mask_mode=mask_mode,
                latency_ms=round((time.perf_counter() - t0) * 1000.0, 2),
            )

        extracted = await asyncio.to_thread(rt.engine.extract_file, filename, mime, raw_bytes)
        if not extracted.extracted_text.strip():
            return DPDPScanResponse(
                request_id=meta_obj.request_id,
                dpdp_enabled=True,
                has_pii=False,
                mask_mode=mask_mode,
                latency_ms=round((time.perf_counter() - t0) * 1000.0, 2),
            )

        summaries, counts, masked_text = await asyncio.to_thread(
            rt.engine.scan_with_preview,
            extracted.extracted_text,
            mask_mode=mask_mode,
            tables=extracted.tables,
        )
        for item in summaries:
            item.location = "attached file"
        latency = round((time.perf_counter() - t0) * 1000.0, 2)
        reason = build_dpdp_reason(counts, scope="attached file") if summaries else ""
        return DPDPScanResponse(
            request_id=meta_obj.request_id,
            dpdp_enabled=True,
            has_pii=bool(summaries),
            total_entities=len(summaries),
            entity_counts=counts,
            entities=summaries,
            masked_text=masked_text[:8000] if summaries else "",
            mask_mode=mask_mode,
            reason=reason,
            latency_ms=latency,
        )

    @app.post("/dpdp/mask", response_model=DPDPMaskResponse, dependencies=[Depends(_check_token)])
    async def mask_prompt(req: DPDPMaskRequest) -> DPDPMaskResponse:
        t0 = time.perf_counter()
        cfg = rt.settings.get()
        mask_mode = req.mask_mode or cfg.dpdp_mask_mode
        res = await asyncio.to_thread(rt.engine.mask, req.text, None, mask_mode=mask_mode)
        return DPDPMaskResponse(
            request_id=req.request_id,
            masked_text=res.sanitized_text,
            total_entities=res.total_entities,
            entity_counts=res.entity_counts,
            mask_mode=mask_mode,
            reason=build_dpdp_reason(res.entity_counts, scope="prompt", action="masked"),
            leakage_validated=res.leakage_validated,
            latency_ms=round((time.perf_counter() - t0) * 1000.0, 2),
        )

    @app.post("/dpdp/mask/file", dependencies=[Depends(_check_token)])
    async def mask_file(
        meta: str = Form(default="{}"),
        data: UploadFile = File(...),
    ) -> dict[str, Any]:
        t0 = time.perf_counter()
        import json

        raw_meta = json.loads(meta) if meta else {}
        cfg = rt.settings.get()
        mask_mode = raw_meta.get("mask_mode") or cfg.dpdp_mask_mode
        raw_bytes = await data.read()
        filename = data.filename or raw_meta.get("file_name") or "upload.bin"
        mime = data.content_type or "application/octet-stream"

        masked_bytes, total, counts, preview = await asyncio.to_thread(
            mask_file_bytes,
            filename,
            mime,
            raw_bytes,
            rt.engine,
            mask_mode=mask_mode,
        )
        return {
            "request_id": str(raw_meta.get("request_id") or "mask-file"),
            "file_name": filename,
            "mime": mime,
            "masked_b64": base64.b64encode(masked_bytes).decode("ascii"),
            "masked_size": len(masked_bytes),
            "total_entities": total,
            "entity_counts": counts,
            "masked_text": preview,
            "mask_mode": mask_mode,
            "reason": build_dpdp_reason(counts, scope="attached file", action="masked"),
            "latency_ms": round((time.perf_counter() - t0) * 1000.0, 2),
        }

    @app.post("/dpdp/event", dependencies=[Depends(_check_token)])
    def log_event(event: DPDPEventPayload) -> dict[str, Any]:
        stored = rt.audit.log(event)
        return {"status": "logged", "request_id": stored["request_id"]}

    return app


app = create_app()
