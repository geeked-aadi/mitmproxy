from typing import Any, Literal
from pydantic import BaseModel, Field, field_validator

Kind = Literal["prompt", "file"]
Site = Literal["chatgpt", "claude", "gemini", "api"]

class HistoryItem(BaseModel):
    role: str
    text: str

class Prompt(BaseModel):
    text: str = ""
    history: list[HistoryItem] = Field(default_factory=list)
    file_ids: list[str] = Field(default_factory=list)

class FileMeta(BaseModel):
    name: str
    mime: str
    size: int = Field(ge=0)
    sha256: str

    @field_validator("sha256")
    @classmethod
    def sha_valid(cls, v: str) -> str:
        if len(v) != 64:
            raise ValueError("sha256 must contain 64 characters")
        return v.lower()

class ScanRequest(BaseModel):
    request_id: str
    kind: Kind
    client_ip: str
    host: str
    site: Site
    ts: str
    prompt: Prompt | None = None
    file: FileMeta | None = None
    client_kind: Literal["proxy_ip", "wireguard"] | None = None
    device_id: str | None = None
    device_label: str | None = None

class Tier0Match(BaseModel):
    rule: str
    category: str = ""
    description: str = ""
    matched_text: str = ""
    excerpt: str = ""
    location: str = ""


class Tier0(BaseModel):
    hit: bool
    rules: list[str]
    matches: list[Tier0Match] = Field(default_factory=list)


class Signal(BaseModel):
    name: str
    share: float


class DetectionFinding(BaseModel):
    category: str
    rule: str
    location: str = ""
    summary: str
    detected_text: str = ""
    score: float | None = None


class ScanResponse(BaseModel):
    request_id: str
    verdict: Literal["ALLOW", "FLAG", "BLOCK"]
    action: Literal["forward", "warn_forward", "synthetic_reply", "403"]
    reason: str
    score: float
    trust: float
    mode: Literal["MONITOR", "ENFORCE"]
    scanned: bool
    tier0: Tier0
    tier1: float | None
    tier2: float | None
    signals: list[Signal]
    findings: list[DetectionFinding] = Field(default_factory=list)
    latency_ms: float
    bad_credit: float
    bad_credit_delta: float
    audit_hash: str
    # Server Edition additive fields. Defaults keep the frozen contract unchanged:
    # existing clients and the frozen tests see exactly the old payload.
    flags: list[str] = Field(default_factory=list)
    degraded: bool = False
    partially_scanned: bool = False
    tier1_detail: dict[str, Any] | None = None

class FileLink(BaseModel):
    request_id: str
    sha256: str
    file_id: str

class EventRecord(BaseModel):
    request_id: str
    client_ip: str
    host: str
    site: str
    kind: str
    verdict: Literal["ALLOW", "FLAG", "BLOCK"]
    action: Literal["forward", "warn_forward", "synthetic_reply", "403"]
    reason: str


class OutputScanRequest(BaseModel):
    request_id: str
    text: str


class OutputScanResponse(BaseModel):
    request_id: str
    flagged: bool
    rules: list[str]
    reason: str
    score: float
