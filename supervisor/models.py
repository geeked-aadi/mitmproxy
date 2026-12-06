"""Data models and enum validation for the gateway supervisor."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Literal

ConnectionMode = Literal["proxy", "wireguard", "both"]
ApplyStatus = Literal["applied", "pending", "failed", "rolled_back"]
DeviceKind = Literal["proxy_ip", "wireguard"]
DeviceStatus = Literal["active", "pending", "revoked"]

VALID_MODES: tuple[ConnectionMode, ...] = ("proxy", "wireguard", "both")


def validate_mode(raw: Any) -> ConnectionMode:
    """Validate mode against the fixed enum; never execute or trust arbitrary strings."""
    val = str(raw or "").strip().lower()
    if val not in VALID_MODES:
        raise ValueError(f"Invalid connection mode {raw!r}; expected one of {VALID_MODES}")
    return val  # type: ignore[return-value]


def sanitize_error(exc: Exception | str, max_len: int = 300) -> str:
    """Return a single-line, secret-free error message for Supabase last_error."""
    text = str(exc).replace("\r", " ").replace("\n", " ").strip()
    if len(text) > max_len:
        text = text[: max_len - 3] + "..."
    return text or "unknown_error"


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


@dataclass(slots=True, frozen=True)
class DeviceRecord:
    """Device row from Supabase `devices` table."""

    id: str
    user_name: str
    label: str
    kind: DeviceKind
    ip: str | None = None
    wg_public_key: str | None = None
    wg_port: int | None = None
    status: DeviceStatus = "active"


@dataclass(slots=True, frozen=True)
class ServerSettings:
    """Single-row `server_settings` state from Supabase."""

    desired_mode: ConnectionMode
    applied_mode: ConnectionMode | None = None
    apply_status: ApplyStatus = "applied"
    last_error: str | None = None
    bind_addresses: tuple[str, ...] = ("127.0.0.1",)
    pac_url: str = ""


@dataclass(slots=True, frozen=True)
class FirewallRuleSpec:
    """Deterministic Windows Firewall rule specification."""

    name: str
    protocol: Literal["TCP", "UDP"]
    port: int
    remote_addresses: tuple[str, ...]
    description: str


@dataclass(slots=True, frozen=True)
class ApplyPlan:
    """Immutable execution plan generated from validated mode + config."""

    mode: ConnectionMode
    bind_addresses: tuple[str, ...]
    regular_specs: tuple[str, ...]
    wireguard_specs: tuple[str, ...]
    firewall_rules: tuple[FirewallRuleSpec, ...]
    pac_url: str
    ca_url: str
    wg_endpoint: str
    wg_ports: dict[str, int] = field(default_factory=dict)

    def to_mode_json(self, updated_at: str | None = None) -> dict[str, Any]:
        return {
            "applied_mode": self.mode,
            "bind_addresses": list(self.bind_addresses),
            "pac_url": self.pac_url,
            "ca_url": self.ca_url,
            "wg_endpoint": self.wg_endpoint,
            "wg_ports": dict(self.wg_ports),
            "updated_at": updated_at or utc_now_iso(),
        }
