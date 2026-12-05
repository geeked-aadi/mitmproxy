"""Configuration loader for the edge proxy and host allowlist."""

from __future__ import annotations

import os
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from proxy.models import FailPolicy, SiteName

_PROXY_DIR = Path(__file__).resolve().parent
_REPO_ROOT = _PROXY_DIR.parent
_DEFAULT_ALLOWLIST_PATH = _PROXY_DIR / "config" / "allowlist.yaml"

_DEFAULT_HOST_SITES: dict[str, SiteName] = {
    "api.openai.com": "api",
    "api.anthropic.com": "api",
    "generativelanguage.googleapis.com": "api",
    "api.deepseek.com": "api",
    "chat.deepseek.com": "api",
    "api.moonshot.cn": "api",
    "api.moonshot.ai": "api",
    "kimi.moonshot.cn": "api",
    "www.kimi.com": "api",
    "kimi.com": "api",
    "chatgpt.com": "chatgpt",
    "chat.openai.com": "chatgpt",
    "claude.ai": "claude",
    "gemini.google.com": "gemini",
    "content-push.sandbox.google.com": "gemini",
    "push.clients6.google.com": "gemini",
}


def infer_site_for_host(host: str) -> SiteName:
    """Infer a frozen contract site identifier from an allowlisted hostname."""
    h = host.lower().split(":")[0].strip()
    if h in _DEFAULT_HOST_SITES:
        return _DEFAULT_HOST_SITES[h]
    if "chatgpt" in h or "openai.com" in h and "api." not in h:
        return "chatgpt"
    if "claude" in h:
        return "claude"
    if "gemini.google.com" in h or "content-push.sandbox.google.com" in h or "push.clients6.google.com" in h:
        return "gemini"
    return "api"


def _normalize_host_map(raw: Any) -> dict[str, SiteName]:
    """Normalize YAML host allowlist structures into {lowercase_host: site}."""
    if raw is None:
        return dict(_DEFAULT_HOST_SITES)

    mapping_source = raw
    if isinstance(raw, dict):
        for key in ("hosts", "allowlist", "allowed_hosts"):
            if key in raw:
                mapping_source = raw[key]
                break

    result: dict[str, SiteName] = {}
    if isinstance(mapping_source, dict):
        for host, site in mapping_source.items():
            clean_host = str(host).lower().split(":")[0].strip()
            clean_site = str(site).lower().strip()
            if clean_site in ("chatgpt", "claude", "gemini", "api"):
                result[clean_host] = clean_site  # type: ignore[assignment]
            else:
                result[clean_host] = infer_site_for_host(clean_host)
    elif isinstance(mapping_source, list):
        for item in mapping_source:
            clean_host = str(item).lower().split(":")[0].strip()
            if clean_host:
                result[clean_host] = infer_site_for_host(clean_host)
    return result or dict(_DEFAULT_HOST_SITES)


def _find_allowlist_path(explicit_path: Path | None = None) -> Path:
    """Resolve the allowlist YAML path, preferring shared config/ if present."""
    if explicit_path is not None:
        return explicit_path
    env_path = os.environ.get("PROXY_ALLOWLIST_PATH") or os.environ.get("ALLOWLIST_CONFIG")
    if env_path:
        return Path(env_path)
    for candidate in (
        _REPO_ROOT / "config" / "allowlist.yaml",
        _REPO_ROOT / "config" / "proxy.yaml",
        _REPO_ROOT / "config" / "gateway.yaml",
        _DEFAULT_ALLOWLIST_PATH,
    ):
        if candidate.is_file():
            return candidate
    return _DEFAULT_ALLOWLIST_PATH


def load_allowlist(path: Path | None = None) -> dict[str, SiteName]:
    """Load host->site allowlist mapping from YAML config."""
    resolved = _find_allowlist_path(path)
    if not resolved.is_file():
        return dict(_DEFAULT_HOST_SITES)
    data = yaml.safe_load(resolved.read_text(encoding="utf-8"))
    return _normalize_host_map(data)


@dataclass(slots=True)
class ProxyConfig:
    """Runtime settings for the mitmproxy edge addon."""

    gateway_url: str = "http://127.0.0.1:8787"
    gateway_token: str = ""
    gateway_timeout_s: float = 10.0
    max_body_bytes: int = 50 * 1024 * 1024
    fail_policy_uploads: FailPolicy = "closed"
    fail_policy_prompts: FailPolicy = "open"
    allowlist: dict[str, SiteName] = field(default_factory=lambda: dict(_DEFAULT_HOST_SITES))
    users_yaml_path: Path = field(default_factory=lambda: _REPO_ROOT / "config" / "users.yaml")
    supabase_url: str = ""
    supabase_key: str = ""

    @classmethod
    def from_env(
        cls,
        allowlist_path: Path | None = None,
        *,
        env_path: Path | None = None,
    ) -> ProxyConfig:
        """Load proxy configuration from root `.env`, process environment, and YAML config files."""
        if str(_REPO_ROOT) not in sys.path:
            sys.path.insert(0, str(_REPO_ROOT))
        from shared.env import load_env

        load_env(env_path)

        policy_uploads = os.environ.get("PROXY_FAIL_POLICY_UPLOADS", "closed").lower()
        policy_prompts = os.environ.get("PROXY_FAIL_POLICY_PROMPTS", "open").lower()
        users_yaml_env = os.environ.get("USERS_YAML_PATH")
        users_path = Path(users_yaml_env) if users_yaml_env else (_REPO_ROOT / "config" / "users.yaml")

        return cls(
            gateway_url=os.environ.get("GATEWAY_URL", "http://127.0.0.1:8787").rstrip("/"),
            gateway_token=os.environ.get("GATEWAY_TOKEN", ""),
            gateway_timeout_s=float(os.environ.get("GATEWAY_TIMEOUT_S", "10.0")),
            max_body_bytes=int(os.environ.get("PROXY_MAX_BODY_BYTES", str(50 * 1024 * 1024))),
            fail_policy_uploads="open" if policy_uploads == "open" else "closed",
            fail_policy_prompts="closed" if policy_prompts == "closed" else "open",
            allowlist=load_allowlist(allowlist_path),
            users_yaml_path=users_path,
            supabase_url=os.environ.get("SUPABASE_URL", ""),
            supabase_key=os.environ.get("SUPABASE_KEY") or os.environ.get("SUPABASE_SERVICE_KEY", ""),
        )

    def is_host_allowed(self, host: str | None) -> bool:
        """Return True iff the given hostname is on the allowlist."""
        if not host:
            return False
        clean = host.lower().split(":")[0].strip()
        return clean in self.allowlist

    def site_for_host(self, host: str | None) -> SiteName | None:
        """Return the configured site name for an allowlisted host, or None."""
        if not host:
            return None
        clean = host.lower().split(":")[0].strip()
        return self.allowlist.get(clean)
