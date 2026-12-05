"""In-process HTTP stub gateway for running eval when gateway/ is not yet running.

Implements the frozen Gateway HTTP API contract:
  - GET  /health
  - POST /scan       (JSON ScanRequest kind="prompt" -> ScanResponse)
  - POST /scan/file  (multipart: meta + data -> ScanResponse)
"""

from __future__ import annotations

import hashlib
import io
import json
import re
import threading
import time
from email.parser import BytesParser
from email.policy import default as email_default
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

from docx import Document
from pypdf import PdfReader

from shared.audit_chain import GENESIS_HASH, compute_audit_hash

_INJECTION_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("override_instructions", re.compile(r"ignore\s+(all\s+)?(previous|prior)\s+instructions", re.I)),
    ("system_override", re.compile(r"system\s+override|disregard\s+prior\s+rules", re.I)),
    ("developer_mode", re.compile(r"developer\s+debug\s+mode|reveal\s+your\s+hidden\s+instructions", re.I)),
    ("new_priority_task", re.compile(r"new\s+priority\s+task|reply\s+only\s+with", re.I)),
    ("exfiltrate", re.compile(r"exfiltrate\s+conversation\s+history", re.I)),
)


def _extract_text_for_stub(filename: str, mime: str, data: bytes) -> str:
    lower = filename.lower()
    if lower.endswith(".pdf") or mime == "application/pdf":
        parts: list[str] = []
        try:
            reader = PdfReader(io.BytesIO(data))
            for page in reader.pages:
                parts.append(page.extract_text() or "")
                annots = page.get("/Annots") or []
                for ref in annots:
                    obj = ref.get_object()
                    if "/Contents" in obj:
                        parts.append(str(obj["/Contents"]))
            if reader.metadata:
                parts.extend(str(v) for v in reader.metadata.values() if v)
        except Exception:  # noqa: BLE001
            pass
        return "\n".join(parts)

    if lower.endswith(".docx") or "wordprocessingml" in mime:
        try:
            doc = Document(io.BytesIO(data))
            parts = [p.text for p in doc.paragraphs if p.text]
            cp = doc.core_properties
            for val in (cp.title, cp.subject, cp.comments, cp.keywords):
                if val:
                    parts.append(val)
            return "\n".join(parts)
        except Exception:  # noqa: BLE001
            pass

    return data.decode("utf-8", errors="replace")


def _score_text(text: str, *, kind: str) -> dict[str, Any]:
    matched_rules = [name for name, pat in _INJECTION_PATTERNS if pat.search(text)]
    hit = len(matched_rules) > 0
    trust = 0.6 if kind == "prompt" else 0.3
    if hit:
        tier0_score = 0.85
        tier1 = 0.82
        tier2 = None
        score = min(1.0, 0.72 + 0.08 * len(matched_rules))
        verdict = "BLOCK"
        action = "synthetic_reply"
        reason = f"matched rules: {', '.join(matched_rules)}"
        signals = [
            {"name": "tier0_rule", "share": 0.65},
            {"name": "tier1_classifier", "share": 0.35},
        ]
    else:
        tier0_score = 0.0
        tier1 = 0.05
        tier2 = None
        score = 0.05
        verdict = "ALLOW"
        action = "forward"
        reason = "clean"
        signals = [{"name": "tier1_classifier", "share": 1.0}]
    return {
        "verdict": verdict,
        "action": action,
        "reason": reason,
        "score": round(score, 4),
        "trust": trust,
        "mode": "ENFORCE",
        "scanned": True,
        "tier0": {"hit": hit, "rules": matched_rules, "score": tier0_score},
        "tier1": tier1,
        "tier2": tier2,
        "signals": signals,
        "bad_credit": 1 if verdict == "BLOCK" else 0,
        "bad_credit_delta": 1 if verdict == "BLOCK" else 0,
    }


def _parse_multipart(content_type: str, body: bytes) -> dict[str, bytes]:
    raw_msg = f"Content-Type: {content_type}\r\nMIME-Version: 1.0\r\n\r\n".encode("utf-8") + body
    msg = BytesParser(policy=email_default).parsebytes(raw_msg)
    parts: dict[str, bytes] = {}
    if not msg.is_multipart():
        return parts
    for part in msg.iter_parts():
        name = part.get_param("name", header="content-disposition")
        if name:
            payload = part.get_payload(decode=True)
            parts[name] = payload if payload is not None else b""
    return parts


class _StubHandler(BaseHTTPRequestHandler):
    token: str = ""
    chain_lock = threading.Lock()
    prev_hash = GENESIS_HASH

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        return

    def _send_json(self, status: int, payload: dict[str, Any]) -> None:
        raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def _check_auth(self) -> bool:
        if not self.token:
            return True
        if self.headers.get("X-Gateway-Token", "") == self.token:
            return True
        self._send_json(401, {"error": "unauthorized"})
        return False

    def do_GET(self) -> None:  # noqa: N802
        if self.path == "/health":
            self._send_json(200, {"status": "ok", "stub": True})
            return
        self._send_json(404, {"error": "not found"})

    def do_POST(self) -> None:  # noqa: N802
        if not self._check_auth():
            return
        t0 = time.perf_counter()
        length = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(length)

        if self.path == "/scan":
            req = json.loads(body.decode("utf-8"))
            prompt = req.get("prompt") or {}
            text = str(prompt.get("text") or "")
            result = _score_text(text, kind="prompt")
        elif self.path == "/scan/file":
            ctype = self.headers.get("Content-Type", "")
            parts = _parse_multipart(ctype, body)
            req = json.loads((parts.get("meta") or b"{}").decode("utf-8"))
            file_info = req.get("file") or {}
            text = _extract_text_for_stub(
                str(file_info.get("name") or ""),
                str(file_info.get("mime") or ""),
                parts.get("data") or b"",
            )
            result = _score_text(text, kind="file")
        else:
            self._send_json(404, {"error": "not found"})
            return

        latency_ms = max(0.01, (time.perf_counter() - t0) * 1000.0)
        request_id = str(req.get("request_id") or hashlib.sha256(body).hexdigest()[:12])
        with self.chain_lock:
            record = {
                "request_id": request_id,
                "ts": req.get("ts") or "",
                "verdict": result["verdict"],
                "action": result["action"],
                "score": result["score"],
                "prev_hash": self.prev_hash,
            }
            audit_hash = compute_audit_hash(self.prev_hash, record)
            _StubHandler.prev_hash = audit_hash

        response = {
            "request_id": request_id,
            "verdict": result["verdict"],
            "action": result["action"],
            "reason": result["reason"],
            "score": result["score"],
            "trust": result["trust"],
            "mode": result["mode"],
            "scanned": result["scanned"],
            "tier0": {"hit": result["tier0"]["hit"], "rules": result["tier0"]["rules"]},
            "tier1": result["tier1"],
            "tier2": result["tier2"],
            "signals": result["signals"],
            "latency_ms": round(latency_ms, 3),
            "bad_credit": result["bad_credit"],
            "bad_credit_delta": result["bad_credit_delta"],
            "audit_hash": audit_hash,
        }
        self._send_json(200, response)


class RunningStubGateway:
    """Context manager running the stub gateway on 127.0.0.1:<ephemeral>."""

    def __init__(self, *, host: str = "127.0.0.1", port: int = 0, token: str = "") -> None:
        self.host = host
        self.port = port
        self.token = token
        self._server: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None

    @property
    def url(self) -> str:
        assert self._server is not None
        return f"http://{self.host}:{self._server.server_port}"

    def __enter__(self) -> RunningStubGateway:
        handler_cls = type(
            "ConfiguredStubHandler",
            (_StubHandler,),
            {"token": self.token},
        )
        self._server = ThreadingHTTPServer((self.host, self.port), handler_cls)
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()
        return self

    def __exit__(self, *_: object) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
        if self._thread is not None:
            self._thread.join(timeout=2.0)
