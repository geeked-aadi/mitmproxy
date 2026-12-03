"""Frozen contract schemas and shared message constants for the edge proxy."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Literal
from uuid import uuid4

from pydantic import BaseModel, Field

SiteName = Literal["chatgpt", "claude", "gemini", "api"]
RequestKind = Literal["prompt", "file"]
VerdictKind = Literal["ALLOW", "FLAG", "BLOCK"]
ActionKind = Literal["forward", "warn_forward", "synthetic_reply", "403"]
ModeKind = Literal["MONITOR", "ENFORCE"]
FailPolicy = Literal["closed", "open"]

FLAGGED_REPLY_TEMPLATE = (
    "This request is flagged ({reason}) and is not being forwarded further."
)
BLOCKED_USER_TEXT = "Access to this service has been disabled by the administrator."


def utc_now_iso() -> str:
    """Return current UTC timestamp in ISO-8601 format with Z suffix."""
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def new_request_id() -> str:
    """Generate a unique request identifier."""
    return uuid4().hex


def format_flagged_reply(reason: str) -> str:
    """Format the fixed synthetic reply text for a flagged/blocked request."""
    clean_reason = reason.strip() or "policy violation"
    return FLAGGED_REPLY_TEMPLATE.format(reason=clean_reason)


class HistoryItem(BaseModel):
    """Single historical turn sent alongside a user prompt."""

    role: str
    text: str


class PromptPayload(BaseModel):
    """Prompt section of ScanRequest when kind == 'prompt'."""

    text: str
    history: list[HistoryItem] = Field(default_factory=list)
    file_ids: list[str] = Field(default_factory=list)


class FileMeta(BaseModel):
    """File metadata section of ScanRequest when kind == 'file'."""

    name: str
    mime: str
    size: int
    sha256: str


class ScanRequest(BaseModel):
    """Frozen ScanRequest contract sent to POST /scan and POST /scan/file."""

    request_id: str = Field(default_factory=new_request_id)
    kind: RequestKind
    client_ip: str
    host: str
    site: SiteName
    ts: str = Field(default_factory=utc_now_iso)
    prompt: PromptPayload | None = None
    file: FileMeta | None = None


class Tier0Result(BaseModel):
    """Tier 0 deterministic rule evaluation details."""

    hit: bool = False
    rules: list[str] = Field(default_factory=list)


class SignalShare(BaseModel):
    """Per-signal contribution share in ScanResponse."""

    name: str
    share: float


class ScanResponse(BaseModel):
    """Frozen ScanResponse contract returned by the gateway."""

    request_id: str
    verdict: VerdictKind
    action: ActionKind
    reason: str = ""
    score: float = 0.0
    trust: float = 0.6
    mode: ModeKind = "ENFORCE"
    scanned: bool = True
    tier0: Tier0Result = Field(default_factory=Tier0Result)
    tier1: float | None = None
    tier2: float | None = None
    signals: list[SignalShare] = Field(default_factory=list)
    latency_ms: float = 0.0
    bad_credit: float = 0.0
    bad_credit_delta: float = 0.0
    audit_hash: str = ""


class FilesLinkRequest(BaseModel):
    """Frozen POST /files/link payload linking file SHA-256 to site file_id."""

    request_id: str
    sha256: str
    file_id: str


class ProxyEvent(BaseModel):
    """Frozen POST /event payload for proxy-originated events."""

    request_id: str = Field(default_factory=new_request_id)
    client_ip: str
    host: str
    site: str
    kind: str
    verdict: VerdictKind
    action: ActionKind
    reason: str


class VerdictDirective(BaseModel):
    """Normalized verdict input accepted by adapter reply/upload_error builders."""

    verdict: VerdictKind = "BLOCK"
    action: ActionKind = "synthetic_reply"
    reason: str = ""
    blocked_user: bool = False
    model: str | None = None
    conversation_id: str | None = None

    @classmethod
    def from_any(
        cls,
        verdict: ScanResponse | VerdictDirective | dict[str, Any] | str,
    ) -> VerdictDirective:
        """Convert a ScanResponse, mapping, or reason string into a VerdictDirective."""
        if isinstance(verdict, cls):
            return verdict
        if isinstance(verdict, ScanResponse):
            return cls(
                verdict=verdict.verdict,
                action=verdict.action,
                reason=verdict.reason,
                blocked_user=False,
            )
        if isinstance(verdict, dict):
            return cls(
                verdict=verdict.get("verdict", "BLOCK"),
                action=verdict.get("action", "synthetic_reply"),
                reason=str(verdict.get("reason", "")),
                blocked_user=bool(verdict.get("blocked_user", False)),
                model=verdict.get("model"),
                conversation_id=verdict.get("conversation_id"),
            )
        return cls(verdict="BLOCK", action="synthetic_reply", reason=str(verdict))

    def render_text(self) -> str:
        """Render the exact fixed user-facing message for this verdict."""
        if self.blocked_user or self.reason == "user_blocked":
            return BLOCKED_USER_TEXT
        return format_flagged_reply(self.reason)


class ParsedRequest(BaseModel):
    """Adapter parse output: one ScanRequest plus optional raw bytes and rewriting metadata."""

    scan_request: ScanRequest
    raw_bytes: bytes | None = None
    user_message_id: str | None = None
    parent_message_id: str | None = None
    conversation_id: str | None = None
    model: str | None = None
    stream: bool = True
    response_format: str = "default"
