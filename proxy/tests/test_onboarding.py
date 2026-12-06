"""Tests for Phase 3 onboarding: OS detection, path-traversal, .mobileconfig, and one-time WG tokens."""

from __future__ import annotations

import plistlib
from pathlib import Path

from proxy.onboarding import (
    OneTimeWireGuardStore,
    build_mobileconfig,
    detect_os_from_ua,
    render_setup_html,
    safe_public_path,
)


def test_detect_os_from_ua() -> None:
    assert detect_os_from_ua("Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X)") == "ios"
    assert detect_os_from_ua("Mozilla/5.0 (Linux; Android 14; Pixel 8)") == "android"
    assert detect_os_from_ua("Mozilla/5.0 (Windows NT 10.0; Win64; x64)") == "windows"
    assert detect_os_from_ua("Mozilla/5.0 (Windows NT 10.0)", override="android") == "android"


def test_safe_public_path_blocks_traversal_and_keys(tmp_path: Path) -> None:
    pub = tmp_path / "public"
    pub.mkdir()
    ca = pub / "ca.crt"
    ca.write_text("CERT", encoding="utf-8")
    key = pub / "mitmproxy-ca-key.pem"
    key.write_text("SECRET", encoding="utf-8")
    secret = tmp_path / "secret.txt"
    secret.write_text("NOPE", encoding="utf-8")

    assert safe_public_path(pub, "ca.crt") == ca.resolve()
    assert safe_public_path(pub, "../secret.txt") is None
    assert safe_public_path(pub, "..\\secret.txt") is None
    assert safe_public_path(pub, "mitmproxy-ca-key.pem") is None
    assert safe_public_path(pub, "ca.crt\x00.txt") is None


def test_build_mobileconfig_with_and_without_password() -> None:
    raw = build_mobileconfig(b"CERTDATA", pac_url="http://192.168.1.10:8088/proxy.pac", ssid="CorpWiFi")
    parsed = plistlib.loads(raw)
    assert len(parsed["PayloadContent"]) == 2
    assert parsed["PayloadContent"][1]["EncryptionType"] == "None"
    assert "Password" not in parsed["PayloadContent"][1]

    raw_pw = build_mobileconfig(
        b"CERTDATA",
        pac_url="http://192.168.1.10:8088/proxy.pac",
        ssid="CorpWiFi",
        wifi_password="secret-wifi-password",
    )
    parsed_pw = plistlib.loads(raw_pw)
    assert parsed_pw["PayloadContent"][1]["EncryptionType"] == "WPA"
    assert parsed_pw["PayloadContent"][1]["Password"] == "secret-wifi-password"


def test_onetime_wireguard_token_single_use() -> None:
    store = OneTimeWireGuardStore(ttl_s=60.0)
    tok = store.issue("dev-wg-1")
    assert store.consume(tok) == "dev-wg-1"
    assert store.consume(tok) is None


def test_render_setup_html_ios_proxy_warning() -> None:
    page = render_setup_html(
        client_os="ios",
        applied_mode="proxy",
        pac_url="http://192.168.1.10:8088/proxy.pac",
        ca_url="http://192.168.1.10:8088/ca.crt",
        last_seen={"seen": True, "seconds_ago": 4},
    )
    assert "requires <code>wireguard</code> mode" in page
    assert "Seen by the gateway 4 seconds ago" in page
