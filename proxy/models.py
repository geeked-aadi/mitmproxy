"""Frozen contract schemas and shared message constants for the edge proxy."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Literal
from uuid import uuid4

from pydantic import BaseModel, Field

from shared.block_reply import (
    BLOCKED_USER_TEXT,
    format_structured_block_reply,
    format_user_blocked_reply,
    synthesize_findings_from_metadata,
)

SiteName = Literal["chatgpt", "claude", "gemini", "api"]
RequestKind = Literal["prompt", "file"]
VerdictKind = Literal["ALLOW", "FLAG", "BLOCK"]
ActionKind = Literal["forward", "warn_forward", "synthetic_reply", "403"]
ModeKind = Literal["MONITOR", "ENFORCE"]
FailPolicy = Literal["closed", "open"]

FLAGGED_REPLY_TEMPLATE = (
    "This request was blocked by our gateway because {reason}."
)


def utc_now_iso() -> str:
    """Return current UTC timestamp in ISO-8601 format with Z suffix."""
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def new_request_id() -> str:
    """Generate a unique request identifier."""
    return uuid4().hex


def clean_mime_type(mime_type: str | None) -> str:
    """Normalize a Content-Type or MIME string by stripping parameters and lowercasing."""
    if not mime_type:
        return "application/octet-stream"
    base = mime_type.split(";", 1)[0].strip().lower()
    return base or "application/octet-stream"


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
    client_kind: Literal["proxy_ip", "wireguard"] | None = None
    device_id: str | None = None
    device_label: str | None = None


class Tier0Match(BaseModel):
    """Individual Tier 0 deterministic rule match and matched text excerpt."""

    rule: str
    category: str = ""
    description: str = ""
    matched_text: str = ""
    excerpt: str = ""
    location: str = ""


class Tier0Result(BaseModel):
    """Tier 0 deterministic rule evaluation details."""

    hit: bool = False
    rules: list[str] = Field(default_factory=list)
    matches: list[Tier0Match] = Field(default_factory=list)


class SignalShare(BaseModel):
    """Per-signal contribution share in ScanResponse."""

    name: str
    share: float


class DetectionFinding(BaseModel):
    """Structured explanation of a single detected security finding."""

    category: str
    rule: str
    location: str = ""
    summary: str
    detected_text: str = ""
    score: float | None = None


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
    partially_scanned: bool = False
    degraded: bool = False
    flags: list[str] = Field(default_factory=list)
    tier0: Tier0Result = Field(default_factory=Tier0Result)
    tier1: float | None = None
    tier2: float | None = None
    tier1_detail: dict[str, Any] | None = None
    signals: list[SignalShare] = Field(default_factory=list)
    findings: list[DetectionFinding] = Field(default_factory=list)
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


def _scan_response_to_inspection(resp: ScanResponse, *, label: str = "Prompt inspection") -> dict[str, Any]:
    return {
        "label": label,
        "verdict": resp.verdict,
        "score": resp.score,
        "trust": resp.trust,
        "mode": resp.mode,
        "scanned": resp.scanned,
        "tier0_hit": resp.tier0.hit,
        "tier0_rules": list(resp.tier0.rules),
        "tier1": resp.tier1,
        "tier2": resp.tier2,
        "signals": [{"name": s.name, "share": s.share} for s in resp.signals],
    }


def _scan_response_findings(resp: ScanResponse, *, source: str = "") -> list[dict[str, Any]]:
    if resp.findings:
        out: list[dict[str, Any]] = []
        for f in resp.findings:
            item = f.model_dump()
            if source and not item.get("source"):
                item["source"] = source
            out.append(item)
        return out
    return synthesize_findings_from_metadata(
        reason=resp.reason,
        tier0_hit=resp.tier0.hit,
        tier0_rules=resp.tier0.rules,
        tier1=resp.tier1,
        tier2=resp.tier2,
        location="prompt" if not source else "file",
        source=source,
    )


class VerdictDirective(BaseModel):
    """Normalized verdict input accepted by adapter reply/upload_error builders."""

    verdict: VerdictKind = "BLOCK"
    action: ActionKind = "synthetic_reply"
    reason: str = ""
    details: str = ""
    findings: list[dict[str, Any]] = Field(default_factory=list)
    inspections: list[dict[str, Any]] = Field(default_factory=list)
    blocked_user: bool = False
    client_ip: str = ""
    host: str = ""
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
                details=format_scan_fault_details(verdict),
                findings=_scan_response_findings(verdict),
                inspections=[_scan_response_to_inspection(verdict)],
                blocked_user=False,
            )
        if isinstance(verdict, dict):
            return cls(
                verdict=verdict.get("verdict", "BLOCK"),
                action=verdict.get("action", "synthetic_reply"),
                reason=str(verdict.get("reason", "")),
                details=str(verdict.get("details", "")),
                findings=list(verdict.get("findings") or []),
                inspections=list(verdict.get("inspections") or []),
                blocked_user=bool(verdict.get("blocked_user", False)),
                client_ip=str(verdict.get("client_ip", "")),
                host=str(verdict.get("host", "")),
                model=verdict.get("model"),
                conversation_id=verdict.get("conversation_id"),
            )
        return cls(verdict="BLOCK", action="synthetic_reply", reason=str(verdict))

    def render_text(self) -> str:
        """Render the user-facing synthetic reply message for this verdict."""
        if self.blocked_user or self.reason == "user_blocked" or self.reason.startswith("user_blocked:"):
            return format_user_blocked_reply(
                reason=self.details or self.reason,
                client_ip=self.client_ip,
                host=self.host,
            )
        if self.findings or self.inspections:
            return format_structured_block_reply(
                verdict=self.verdict,
                reason=self.reason,
                findings=self.findings,
                inspections=self.inspections,
            )
        base = format_flagged_reply(self.reason)
        if self.details:
            return f"{base}\n\n{self.details}"
        return base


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


def _format_size(size_bytes: int) -> str:
    if size_bytes < 1024:
        return f"{size_bytes} B"
    if size_bytes < 1024 * 1024:
        return f"{size_bytes / 1024:.1f} KB"
    return f"{size_bytes / (1024 * 1024):.2f} MB"


def _format_signals(signals: list[SignalShare]) -> str:
    if not signals:
        return "-"
    return ", ".join(f"{sig.name} ({round(sig.share * 100)}%)" for sig in signals)


class FileFault(BaseModel):
    """Detailed fault record for an uploaded file accepted at upload time and enforced on prompt send."""

    file_name: str = "upload.bin"
    mime: str = "application/octet-stream"
    size: int = 0
    sha256: str = ""
    file_id: str | None = None
    request_id: str = ""
    verdict: VerdictKind = "BLOCK"
    reason: str = ""
    score: float = 1.0
    trust: float = 0.3
    mode: ModeKind = "ENFORCE"
    scanned: bool = False
    tier0: Tier0Result = Field(default_factory=Tier0Result)
    tier1: float | None = None
    tier2: float | None = None
    signals: list[SignalShare] = Field(default_factory=list)
    findings: list[DetectionFinding] = Field(default_factory=list)
    blocked_user: bool = False

    @classmethod
    def from_scan_response(
        cls,
        item: ParsedRequest,
        resp: ScanResponse,
        *,
        file_id: str | None = None,
    ) -> FileFault:
        """Build a FileFault from a parsed file upload and its gateway ScanResponse."""
        meta = item.scan_request.file
        return cls(
            file_name=meta.name if meta else "upload.bin",
            mime=meta.mime if meta else "application/octet-stream",
            size=meta.size if meta else len(item.raw_bytes or b""),
            sha256=meta.sha256 if meta else "",
            file_id=file_id,
            request_id=resp.request_id,
            verdict=resp.verdict,
            reason=resp.reason or "policy violation",
            score=resp.score,
            trust=resp.trust,
            mode=resp.mode,
            scanned=resp.scanned,
            tier0=resp.tier0,
            tier1=resp.tier1,
            tier2=resp.tier2,
            signals=list(resp.signals),
            findings=list(resp.findings),
        )

    def _source_label(self, file_id_override: str | None = None) -> str:
        fid = file_id_override or self.file_id
        id_part = f"id: {fid}, " if fid else ""
        sha_part = f", sha256: {self.sha256[:12]}.." if self.sha256 else ""
        return f"Uploaded file ({id_part}{_format_size(self.size)}, {clean_mime_type(self.mime)}{sha_part})"

    def to_findings(self, file_id_override: str | None = None) -> list[dict[str, Any]]:
        source = self._source_label(file_id_override)
        if self.findings:
            out: list[dict[str, Any]] = []
            for f in self.findings:
                item = f.model_dump()
                if not item.get("source"):
                    item["source"] = source
                out.append(item)
            return out
        return synthesize_findings_from_metadata(
            reason=self.reason,
            tier0_hit=self.tier0.hit,
            tier0_rules=self.tier0.rules,
            tier1=self.tier1,
            tier2=self.tier2,
            location=self.file_name,
            source=source,
        )

    def to_inspection(self, file_id_override: str | None = None) -> dict[str, Any]:
        fid = file_id_override or self.file_id
        label = f"File {self.file_name}" + (f" ({fid})" if fid else "")
        return {
            "label": label,
            "verdict": self.verdict,
            "score": self.score,
            "trust": self.trust,
            "mode": self.mode,
            "scanned": self.scanned,
            "tier0_hit": self.tier0.hit,
            "tier0_rules": list(self.tier0.rules),
            "tier1": self.tier1,
            "tier2": self.tier2,
            "signals": [{"name": s.name, "share": s.share} for s in self.signals],
        }

    def format_detail(self, file_id_override: str | None = None) -> str:
        """Format a multi-line fault report for this uploaded file."""
        fid = file_id_override or self.file_id
        id_part = f"id: {fid}, " if fid else ""
        sha_part = f", sha256: {self.sha256[:12]}.." if self.sha256 else ""
        t0_str = f"HIT ({', '.join(self.tier0.rules)})" if self.tier0.hit else "-"
        t1_str = f"{self.tier1:.2f}" if self.tier1 is not None else "-"
        t2_str = f"{self.tier2:.2f}" if self.tier2 is not None else "-"
        lines = [
            f"- File: {self.file_name} ({id_part}{_format_size(self.size)}, {self.mime}{sha_part})",
            f"  Verdict: {self.verdict} | Risk Score: {self.score:.2f} | Trust: {self.trust:.2f} | Mode: {self.mode} | Scanned: {'yes' if self.scanned else 'no'}",
            f"  Fault: {self.reason or 'policy violation'}",
            f"  Tier 0: {t0_str} | Tier 1: {t1_str} | Tier 2: {t2_str}",
            f"  Signals: {_format_signals(self.signals)}",
        ]
        return "\n".join(lines)


def format_scan_fault_details(resp: ScanResponse, *, title: str = "Prompt inspection") -> str:
    """Format a multi-line fault report from a gateway ScanResponse."""
    t0_str = f"HIT ({', '.join(resp.tier0.rules)})" if resp.tier0.hit else "-"
    t1_str = f"{resp.tier1:.2f}" if resp.tier1 is not None else "-"
    t2_str = f"{resp.tier2:.2f}" if resp.tier2 is not None else "-"
    return "\n".join(
        [
            f"- {title}:",
            f"  Verdict: {resp.verdict} | Risk Score: {resp.score:.2f} | Trust: {resp.trust:.2f} | Mode: {resp.mode} | Scanned: {'yes' if resp.scanned else 'no'}",
            f"  Fault: {resp.reason or 'policy violation'}",
            f"  Tier 0: {t0_str} | Tier 1: {t1_str} | Tier 2: {t2_str}",
            f"  Signals: {_format_signals(resp.signals)}",
        ]
    )


def build_prompt_fault_directive(
    *,
    file_faults: list[tuple[str, FileFault]],
    prompt_resp: ScanResponse | None,
    model: str | None = None,
    conversation_id: str | None = None,
) -> VerdictDirective:
    """Build a VerdictDirective combining detailed file faults and prompt scan results."""
    summary_parts: list[str] = []
    detail_blocks: list[str] = []
    findings: list[dict[str, Any]] = []
    inspections: list[dict[str, Any]] = []

    for fid, fault in file_faults:
        fid_label = fid or fault.file_id or "attached"
        summary_parts.append(
            f"attached file '{fault.file_name}' ({fid_label}) failed security inspection: {fault.reason or 'policy violation'}"
        )
        detail_blocks.append(fault.format_detail(file_id_override=fid_label))
        findings.extend(fault.to_findings(file_id_override=fid_label))
        inspections.append(fault.to_inspection(file_id_override=fid_label))

    if prompt_resp is not None:
        prompt_reason = prompt_resp.reason or "policy violation"
        # Avoid duplicating generic "prompt references uncleared file <id>" when we have the exact file fault
        is_known_uncleared_only = (
            bool(file_faults)
            and (
                prompt_reason.startswith("prompt references uncleared file ")
                or prompt_reason.startswith("referenced file ")
            )
            and any(fid and fid in prompt_reason for fid, _ in file_faults)
        )
        is_stub_uncleared_only = (
            bool(file_faults)
            and "uncleared_file" in prompt_resp.tier0.rules
        )
        if not (is_known_uncleared_only or is_stub_uncleared_only):
            summary_parts.append(prompt_reason)
            detail_blocks.append(format_scan_fault_details(prompt_resp, title="Prompt inspection"))
            findings.extend(_scan_response_findings(prompt_resp))
            inspections.append(_scan_response_to_inspection(prompt_resp, label="Prompt inspection"))
        elif not detail_blocks:
            detail_blocks.append(format_scan_fault_details(prompt_resp, title="Prompt inspection"))
            findings.extend(_scan_response_findings(prompt_resp))
            inspections.append(_scan_response_to_inspection(prompt_resp, label="Prompt inspection"))

    if not summary_parts:
        summary = prompt_resp.reason if prompt_resp is not None else "policy violation"
    else:
        summary = "; ".join(summary_parts)

    details = "Fault details:\n" + "\n".join(detail_blocks) if detail_blocks else ""
    blocked_user = any(fault.blocked_user for _, fault in file_faults) and len(file_faults) == 1 and prompt_resp is None
    verdict = prompt_resp.verdict if prompt_resp is not None else (file_faults[0][1].verdict if file_faults else "BLOCK")

    return VerdictDirective(
        verdict=verdict,
        action="synthetic_reply",
        reason=summary,
        details=details,
        findings=findings,
        inspections=inspections,
        blocked_user=blocked_user,
        model=model,
        conversation_id=conversation_id,
    )

