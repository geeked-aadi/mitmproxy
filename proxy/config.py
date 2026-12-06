"""Configuration loader for the edge proxy, gateway.yaml proxy section, and host allowlist."""

from __future__ import annotations

import os
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from proxy.models import FailPolicy, SiteName

_PROXY_DIR = Path(__file__).resolve().parent
_REPO_ROOT = _PROXY_DIR.parent
_DEFAULT_ALLOWLIST_PATH = _PROXY_DIR / "config" / "allowlist.yaml"
_PROGRAM_DATA_CONFIG = Path(r"C:\ProgramData\llmgw\config\gateway.yaml")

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
    "www.kimi.ai": "api",
    "kimi.ai": "api",
    "chatgpt.com": "chatgpt",
    "chat.openai.com": "chatgpt",
    "claude.ai": "claude",
    "gemini.google.com": "gemini",
    "content-push.sandbox.google.com": "gemini",
    "push.clients6.google.com": "gemini",
}

_DEFAULT_STORAGE_HOSTS: tuple[str, ...] = (
    "files.oaiusercontent.com",
    "content-push.sandbox.google.com",
    "push.clients6.google.com",
)


def infer_site_for_host(host: str) -> SiteName:
    """Infer a frozen contract site identifier from an allowlisted hostname."""
    h = host.lower().split(":")[0].strip()
    if h in _DEFAULT_HOST_SITES:
        return _DEFAULT_HOST_SITES[h]
    if "chatgpt" in h or ("openai.com" in h and "api." not in h) or "oaiusercontent.com" in h:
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
        if isinstance(raw.get("proxy"), dict):
            proxy_sec = raw["proxy"]
            for key in ("hosts", "allowlist", "allowed_hosts", "allow_hosts"):
                if key in proxy_sec:
                    mapping_source = proxy_sec[key]
                    break
        else:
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


def _find_gateway_yaml_path(explicit_path: Path | None = None) -> Path | None:
    """Locate gateway.yaml if present in explicit path, env, ProgramData, or repo root/config."""
    if explicit_path is not None:
        return explicit_path if explicit_path.is_file() else None
    env_path = (
        os.environ.get("GATEWAY_CONFIG_PATH")
        or os.environ.get("GATEWAY_CONFIG")
        or os.environ.get("GATEWAY_YAML")
    )
    if env_path:
        p = Path(env_path)
        return p if p.is_file() else None
    candidates = [
        _REPO_ROOT / "gateway.yaml",
        _REPO_ROOT / "config" / "gateway.yaml",
    ]
    if os.name == "nt":
        candidates.append(_PROGRAM_DATA_CONFIG)
    for candidate in candidates:
        if candidate.is_file():
            return candidate
    return None


def load_gateway_yaml(path: Path | None = None) -> dict[str, Any]:
    """Load full gateway.yaml dictionary if found, else empty dict."""
    resolved = _find_gateway_yaml_path(path)
    if resolved is None or not resolved.is_file():
        return {}
    data = yaml.safe_load(resolved.read_text(encoding="utf-8"))
    return data if isinstance(data, dict) else {}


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


def _read_secret_value(env_key: str, file_env_key: str, yaml_file_path: Any = None) -> str:
    """Read a secret from environment variable or an ACL-restricted secret file."""
    direct = os.environ.get(env_key, "")
    if direct:
        return direct.strip()
    file_candidate = os.environ.get(file_env_key) or (str(yaml_file_path) if yaml_file_path else "")
    if file_candidate:
        p = Path(file_candidate)
        if p.is_file():
            return p.read_text(encoding="utf-8").strip()
    return ""


def _parse_bool(val: Any, default: bool = False) -> bool:
    if isinstance(val, bool):
        return val
    if val is None:
        return default
    return str(val).strip().lower() in ("1", "true", "yes", "on")


def _normalize_storage_hosts(raw: Any) -> list[str]:
    hosts: list[str] = list(_DEFAULT_STORAGE_HOSTS)
    if isinstance(raw, (list, tuple)):
        for item in raw:
            h = str(item).lower().split(":")[0].strip()
            if h and h not in hosts:
                hosts.append(h)
    elif isinstance(raw, str) and raw.strip():
        for part in raw.split(","):
            h = part.lower().split(":")[0].strip()
            if h and h not in hosts:
                hosts.append(h)
    return hosts


def build_allow_hosts_regexes(
    allowlist: dict[str, SiteName],
    extra_hosts: list[str] | tuple[str, ...] = (),
    custom_regexes: list[str] | tuple[str, ...] = (),
) -> list[str]:
    """Build mitmproxy --allow-hosts regex patterns from allowlist and storage hosts."""
    patterns: list[str] = []
    seen: set[str] = set()
    for host in [*allowlist.keys(), *extra_hosts]:
        clean = str(host).lower().split(":")[0].strip()
        if not clean:
            continue
        pat = rf"^{re.escape(clean)}(?::\d+)?$"
        if pat not in seen:
            seen.add(pat)
            patterns.append(pat)
    for pat in custom_regexes:
        p = str(pat).strip()
        if p and p not in seen:
            seen.add(p)
            patterns.append(p)
    return patterns


@dataclass(slots=True)
class ProxyConfig:
    """Runtime settings for the mitmproxy edge addon and Windows host services."""

    gateway_url: str = "http://127.0.0.1:8787"
    gateway_token: str = ""
    gateway_timeout_s: float = 10.0
    max_body_bytes: int = 50 * 1024 * 1024
    fail_policy_uploads: FailPolicy = "closed"
    fail_policy_prompts: FailPolicy = "open"
    allowlist: dict[str, SiteName] = field(default_factory=lambda: dict(_DEFAULT_HOST_SITES))
    storage_hosts: list[str] = field(default_factory=lambda: list(_DEFAULT_STORAGE_HOSTS))
    allow_hosts_extra_regexes: list[str] = field(default_factory=list)
    users_yaml_path: Path = field(default_factory=lambda: _REPO_ROOT / "config" / "users.yaml")
    supabase_url: str = ""
    supabase_key: str = ""

    # Server Edition host / network / service settings
    listen_host: str = "127.0.0.1"
    listen_port: int = 8080
    confdir: Path = field(default_factory=lambda: _PROXY_DIR / "certs")
    flow_detail: int = 0
    wireguard_enabled: bool = False
    wireguard_port: int = 51820
    wireguard_conf: Path = field(default_factory=lambda: _PROXY_DIR / "certs" / "wireguard.conf")
    wireguard_peers_path: Path = field(default_factory=lambda: _REPO_ROOT / "config" / "wireguard_peers.yaml")
    wireguard_drop_udp_443: bool = True
    pac_host: str = "127.0.0.1"
    pac_port: int = 8088
    public_dir: Path = field(default_factory=lambda: _PROXY_DIR / "public")
    spool_path: Path = field(default_factory=lambda: _REPO_ROOT / "data" / "audit" / "proxy_spool.jsonl")
    ready_poll_interval_s: float = 1.0
    ready_timeout_s: float = 120.0

    @classmethod
    def from_env(
        cls,
        allowlist_path: Path | None = None,
        *,
        env_path: Path | None = None,
        gateway_yaml_path: Path | None = None,
    ) -> ProxyConfig:
        """Load proxy configuration from root `.env`, process environment, and gateway/allowlist YAML."""
        if str(_REPO_ROOT) not in sys.path:
            sys.path.insert(0, str(_REPO_ROOT))
        from shared.env import load_env

        load_env(env_path)

        gw_yaml = load_gateway_yaml(gateway_yaml_path)
        proxy_sec = gw_yaml.get("proxy") if isinstance(gw_yaml.get("proxy"), dict) else {}
        gateway_sec = gw_yaml.get("server") if isinstance(gw_yaml.get("server"), dict) else (
            gw_yaml.get("gateway") if isinstance(gw_yaml.get("gateway"), dict) else {}
        )
        secrets_sec = gw_yaml.get("secrets") if isinstance(gw_yaml.get("secrets"), dict) else {}

        # Gateway URL
        default_gw_url = "http://127.0.0.1:8787"
        if isinstance(gateway_sec.get("host"), str) and gateway_sec.get("port"):
            default_gw_url = f"http://{gateway_sec['host']}:{gateway_sec['port']}"
        yaml_gw_url = proxy_sec.get("gateway_url") or gateway_sec.get("url") or default_gw_url
        gateway_url = os.environ.get("GATEWAY_URL", str(yaml_gw_url)).rstrip("/")

        # Secrets from env or ACL-restricted file
        token_env_name = str(gateway_sec.get("token_env") or "GATEWAY_TOKEN")
        gateway_token = _read_secret_value(
            token_env_name,
            "GATEWAY_TOKEN_FILE",
            secrets_sec.get("gateway_token_file") or proxy_sec.get("gateway_token_file"),
        ) or _read_secret_value("GATEWAY_TOKEN", "GATEWAY_TOKEN_FILE")
        supabase_key = _read_secret_value(
            "SUPABASE_SERVICE_KEY",
            "SUPABASE_SERVICE_KEY_FILE",
            secrets_sec.get("supabase_service_key_file"),
        ) or os.environ.get("SUPABASE_KEY", "")

        policy_uploads = str(
            os.environ.get(
                "PROXY_FAIL_POLICY_UPLOADS",
                proxy_sec.get("fail_policy_uploads", "closed"),
            )
        ).lower()
        policy_prompts = str(
            os.environ.get(
                "PROXY_FAIL_POLICY_PROMPTS",
                proxy_sec.get("fail_policy_prompts", "open"),
            )
        ).lower()

        users_yaml_val = os.environ.get("USERS_YAML_PATH") or proxy_sec.get("users_yaml_path")
        users_path = Path(users_yaml_val) if users_yaml_val else (_REPO_ROOT / "config" / "users.yaml")

        # Allowlist: explicit path > env > gateway.yaml proxy.hosts/allowlist > config/allowlist.yaml
        resolved_allowlist: dict[str, SiteName]
        if allowlist_path is not None or os.environ.get("PROXY_ALLOWLIST_PATH") or os.environ.get("ALLOWLIST_CONFIG"):
            resolved_allowlist = load_allowlist(allowlist_path)
        elif any(k in proxy_sec for k in ("hosts", "allowlist", "allowed_hosts")):
            resolved_allowlist = _normalize_host_map(proxy_sec)
        else:
            resolved_allowlist = load_allowlist(None)

        storage_hosts = _normalize_storage_hosts(
            os.environ.get("PROXY_STORAGE_HOSTS") or proxy_sec.get("storage_hosts")
        )
        raw_regexes = proxy_sec.get("allow_hosts_regex") or []
        extra_regexes = [str(x) for x in raw_regexes] if isinstance(raw_regexes, list) else []

        listen_host = str(os.environ.get("PROXY_LISTEN_HOST", proxy_sec.get("listen_host", "127.0.0.1"))).strip()
        listen_port = int(os.environ.get("PROXY_LISTEN_PORT", proxy_sec.get("listen_port", 8080)))

        default_confdir = _PROXY_DIR / "certs"
        confdir_val = os.environ.get("PROXY_CONFDIR") or proxy_sec.get("confdir")
        confdir = Path(confdir_val) if confdir_val else default_confdir

        wg_sec = proxy_sec.get("wireguard") if isinstance(proxy_sec.get("wireguard"), dict) else {}
        wireguard_enabled = _parse_bool(
            os.environ.get("PROXY_WIREGUARD_ENABLED"),
            _parse_bool(wg_sec.get("enabled"), False),
        )
        wireguard_port = int(os.environ.get("PROXY_WIREGUARD_PORT", wg_sec.get("port", 51820)))
        wg_conf_val = os.environ.get("PROXY_WIREGUARD_CONF") or wg_sec.get("conf_path")
        wireguard_conf = Path(wg_conf_val) if wg_conf_val else (confdir / "wireguard.conf")
        wg_peers_val = os.environ.get("PROXY_WIREGUARD_PEERS_PATH") or wg_sec.get("peers_path")
        wireguard_peers_path = (
            Path(wg_peers_val) if wg_peers_val else (_REPO_ROOT / "config" / "wireguard_peers.yaml")
        )
        wireguard_drop_udp_443 = _parse_bool(
            os.environ.get("PROXY_WIREGUARD_DROP_UDP_443"),
            _parse_bool(wg_sec.get("drop_udp_443"), True),
        )

        pac_sec = proxy_sec.get("pac") if isinstance(proxy_sec.get("pac"), dict) else {}
        pac_host = str(os.environ.get("PROXY_PAC_HOST", pac_sec.get("host", listen_host))).strip()
        pac_port = int(os.environ.get("PROXY_PAC_PORT", pac_sec.get("port", 8088)))
        public_dir_val = os.environ.get("PROXY_PUBLIC_DIR") or pac_sec.get("public_dir")
        public_dir = Path(public_dir_val) if public_dir_val else (_PROXY_DIR / "public")

        spool_val = os.environ.get("PROXY_SPOOL_PATH") or proxy_sec.get("spool_path")
        spool_path = (
            Path(spool_val) if spool_val else (_REPO_ROOT / "data" / "audit" / "proxy_spool.jsonl")
        )

        return cls(
            gateway_url=gateway_url,
            gateway_token=gateway_token,
            gateway_timeout_s=float(os.environ.get("GATEWAY_TIMEOUT_S", proxy_sec.get("gateway_timeout_s", 10.0))),
            max_body_bytes=int(
                os.environ.get("PROXY_MAX_BODY_BYTES", proxy_sec.get("max_body_bytes", 50 * 1024 * 1024))
            ),
            fail_policy_uploads="open" if policy_uploads == "open" else "closed",
            fail_policy_prompts="closed" if policy_prompts == "closed" else "open",
            allowlist=resolved_allowlist,
            storage_hosts=storage_hosts,
            allow_hosts_extra_regexes=extra_regexes,
            users_yaml_path=users_path,
            supabase_url=os.environ.get("SUPABASE_URL", ""),
            supabase_key=supabase_key,
            listen_host=listen_host,
            listen_port=listen_port,
            confdir=confdir,
            flow_detail=int(os.environ.get("PROXY_FLOW_DETAIL", proxy_sec.get("flow_detail", 0))),
            wireguard_enabled=wireguard_enabled,
            wireguard_port=wireguard_port,
            wireguard_conf=wireguard_conf,
            wireguard_peers_path=wireguard_peers_path,
            wireguard_drop_udp_443=wireguard_drop_udp_443,
            pac_host=pac_host,
            pac_port=pac_port,
            public_dir=public_dir,
            spool_path=spool_path,
            ready_poll_interval_s=float(
                os.environ.get("PROXY_READY_POLL_INTERVAL_S", proxy_sec.get("ready_poll_interval_s", 1.0))
            ),
            ready_timeout_s=float(
                os.environ.get("PROXY_READY_TIMEOUT_S", proxy_sec.get("ready_timeout_s", 120.0))
            ),
        )

    def is_host_allowed(self, host: str | None) -> bool:
        """Return True iff the given hostname is on the allowlist or configured storage hosts."""
        if not host:
            return False
        clean = host.lower().split(":")[0].strip()
        if clean in self.allowlist or clean in self.storage_hosts:
            return True
        for pattern in self.allow_hosts_extra_regexes:
            try:
                if re.search(pattern, clean, re.IGNORECASE):
                    return True
            except re.error:
                continue
        return False

    def site_for_host(self, host: str | None) -> SiteName | None:
        """Return the configured site name for an allowlisted host, or None."""
        if not host:
            return None
        clean = host.lower().split(":")[0].strip()
        if clean in self.allowlist:
            return self.allowlist[clean]
        if clean in self.storage_hosts:
            return infer_site_for_host(clean)
        return None

    def allow_hosts_regexes(self) -> list[str]:
        """Return mitmproxy --allow-hosts regex patterns for allowlisted and storage hosts."""
        return build_allow_hosts_regexes(
            self.allowlist,
            self.storage_hosts,
            self.allow_hosts_extra_regexes,
        )
