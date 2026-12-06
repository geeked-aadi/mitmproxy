"""Onboarding helpers: OS detection, .mobileconfig generator, one-time WireGuard tokens, and path-traversal guard."""

from __future__ import annotations

import base64
import html
import plistlib
import secrets
import threading
import time
import uuid
from pathlib import Path
from typing import Any, Literal

ClientOS = Literal["windows", "macos", "linux", "ios", "android", "other"]


def detect_os_from_ua(user_agent: str, override: str | None = None) -> ClientOS:
    """Detect client OS from User-Agent with optional explicit override."""
    if override:
        ov = override.strip().lower()
        if ov in ("windows", "macos", "linux", "ios", "android", "other"):
            return ov  # type: ignore[return-value]
    ua = (user_agent or "").lower()
    if "iphone" in ua or "ipad" in ua or "ipod" in ua:
        return "ios"
    if "android" in ua:
        return "android"
    if "windows" in ua:
        return "windows"
    if "macintosh" in ua or "mac os x" in ua:
        return "macos"
    if "linux" in ua:
        return "linux"
    return "other"


def safe_public_path(public_dir: Path, rel_path: str) -> Path | None:
    """Resolve a relative path inside public_dir, blocking traversal and private keys."""
    if not rel_path or "\x00" in rel_path:
        return None
    clean = rel_path.lstrip("/\\")
    if not clean:
        return None
    base = public_dir.resolve()
    try:
        target = (base / clean).resolve()
    except OSError:
        return None
    if target == base or base not in target.parents:
        return None
    lower_name = target.name.lower()
    if lower_name.endswith(".key") or "private" in lower_name or "ca-key" in lower_name:
        return None
    return target if target.is_file() else None


def build_mobileconfig(
    ca_cert_bytes: bytes,
    *,
    pac_url: str | None = None,
    ssid: str | None = None,
    wifi_password: str | None = None,
    organization: str = "Prompt Injection Gateway",
) -> bytes:
    """Generate an Apple .mobileconfig profile (CA cert + optional per-SSID Wi-Fi PAC).

    Never stores or logs wifi_password.
    """
    payloads: list[dict[str, Any]] = [
        {
            "PayloadType": "com.apple.security.root",
            "PayloadVersion": 1,
            "PayloadIdentifier": f"com.llmgw.ca.{uuid.uuid4()}",
            "PayloadUUID": str(uuid.uuid4()).upper(),
            "PayloadDisplayName": f"{organization} Root CA",
            "PayloadContent": ca_cert_bytes,
        }
    ]
    if ssid and pac_url:
        wifi_payload: dict[str, Any] = {
            "PayloadType": "com.apple.wifi.managed",
            "PayloadVersion": 1,
            "PayloadIdentifier": f"com.llmgw.wifi.{uuid.uuid4()}",
            "PayloadUUID": str(uuid.uuid4()).upper(),
            "PayloadDisplayName": f"Wi-Fi ({ssid})",
            "SSID_STR": ssid,
            "HIDDEN_NETWORK": False,
            "AutoJoin": True,
            "EncryptionType": "WPA" if wifi_password else "None",
            "ProxyType": "Auto",
            "ProxyPACURL": pac_url,
            "ProxyPACFallbackAllowed": False,
        }
        if wifi_password:
            wifi_payload["Password"] = wifi_password
        payloads.append(wifi_payload)

    profile: dict[str, Any] = {
        "PayloadType": "Configuration",
        "PayloadVersion": 1,
        "PayloadIdentifier": f"com.llmgw.profile.{uuid.uuid4()}",
        "PayloadUUID": str(uuid.uuid4()).upper(),
        "PayloadDisplayName": organization,
        "PayloadOrganization": organization,
        "PayloadContent": payloads,
    }
    return plistlib.dumps(profile, fmt=plistlib.FMT_XML)


class OneTimeWireGuardStore:
    """In-memory, short-lived, single-use token store for WireGuard config/QR delivery."""

    def __init__(self, ttl_s: float = 300.0) -> None:
        self.ttl_s = ttl_s
        self._lock = threading.Lock()
        self._tokens: dict[str, tuple[str, float]] = {}

    def issue(self, device_id: str) -> str:
        token = secrets.token_urlsafe(24)
        expires_at = time.monotonic() + self.ttl_s
        with self._lock:
            self._tokens[token] = (device_id, expires_at)
        return token

    def consume(self, token: str) -> str | None:
        now = time.monotonic()
        with self._lock:
            entry = self._tokens.pop(token, None)
        if entry is None:
            return None
        device_id, expires_at = entry
        if now > expires_at:
            return None
        return device_id


def render_setup_html(
    *,
    client_os: ClientOS,
    applied_mode: str,
    pac_url: str,
    ca_url: str,
    last_seen: dict[str, Any] | None = None,
) -> str:
    """Render OS-aware onboarding HTML page."""
    esc_mode = html.escape(applied_mode)
    esc_pac = html.escape(pac_url)
    esc_ca = html.escape(ca_url)
    ios_warn = ""
    if client_os == "ios" and applied_mode == "proxy":
        ios_warn = (
            "<p class='warn'><strong>Note:</strong> iPhone off Wi-Fi (cellular) "
            "requires <code>wireguard</code> mode. Currently in <code>proxy</code> mode (Wi-Fi only).</p>"
        )
    seen_html = (
        "<p>Gateway status: Not yet seen. Troubleshooting: "
        "(1) CA not trusted, (2) proxy not set, (3) wrong network, "
        "(4) client isolation on the AP, (5) wrong Windows Firewall profile.</p>"
    )
    if last_seen and last_seen.get("seen"):
        secs = int(last_seen.get("seconds_ago") or 0)
        seen_html = f"<p class='ok'>Seen by the gateway {secs} seconds ago.</p>"

    os_steps = ""
    if client_os == "windows":
        os_steps = (
            "<h2>Windows (Edge only)</h2>"
            "<p>Configure Edge policy keys <code>ProxyMode=pac_script</code> and "
            f"<code>ProxyPacUrl={esc_pac}</code>, or launch a dedicated Edge profile "
            "(other browsers are not affected):</p>"
            f"<pre>msedge.exe --user-data-dir=%TEMP%\\edge-llmgw --proxy-pac-url={esc_pac}</pre>"
            "<p><small>Chrome note: Chrome respects system proxy settings unless launched with its own flag.</small></p>"
        )
    elif client_os == "android":
        os_steps = (
            "<h2>Android (Wi-Fi PAC)</h2>"
            f"<p>Set Wi-Fi Proxy to Auto-Config with PAC URL <code>{esc_pac}</code> and install the user CA. "
            "Chrome trusts user CAs; many native apps do not.</p>"
        )
    elif client_os == "ios":
        os_steps = (
            "<h2>iPhone / iPad (Wi-Fi PAC)</h2>"
            "<p>Install the <code>.mobileconfig</code> profile, then enable full trust in "
            "<strong>Settings → General → About → Certificate Trust Settings</strong>.</p>"
        )

    return (
        "<!doctype html><html><head><meta charset='utf-8'>"
        "<title>Gateway Setup</title></head><body>"
        f"<h1>Gateway Setup ({html.escape(client_os)})</h1>"
        f"<p>Active mode: <strong>{esc_mode}</strong></p>"
        f"{ios_warn}"
        f"<p>CA Certificate: <a href='{esc_ca}'>{esc_ca}</a></p>"
        f"<p>PAC URL: <code>{esc_pac}</code></p>"
        f"{os_steps}"
        f"{seen_html}"
        "</body></html>"
    )
