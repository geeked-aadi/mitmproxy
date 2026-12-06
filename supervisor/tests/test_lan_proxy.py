"""Phase 1 (LAN Proxy Only) tests: LAN source allowlist, firewall profile, PAC content, onboarding."""

from __future__ import annotations

from proxy.onboarding import detect_os_from_ua, render_setup_html
from proxy.pac import generate_pac_content
from supervisor.firewall import build_netsh_or_ps_commands, compute_firewall_diff
from supervisor.lan_guard import is_lan_source_ip
from supervisor.models import FirewallRuleSpec


def test_lan_source_allowlist() -> None:
    cidrs = ("192.168.1.0/24", "10.0.0.0/8")
    assert is_lan_source_ip("192.168.1.42", cidrs) is True
    assert is_lan_source_ip("10.1.2.3", cidrs) is True
    assert is_lan_source_ip("8.8.8.8", cidrs) is False
    assert is_lan_source_ip("not-an-ip", cidrs) is False


def test_firewall_rule_includes_profile() -> None:
    rule = FirewallRuleSpec(
        name="llmgw-proxy-tcp-8080",
        protocol="TCP",
        port=8080,
        remote_addresses=("192.168.1.0/24",),
        description="LAN proxy",
    )
    diff = compute_firewall_diff([rule], set())
    cmds = build_netsh_or_ps_commands(diff, profile="Private")
    assert len(cmds) == 1
    assert "-Profile Private" in cmds[0][-1]


def test_pac_routes_only_llm_hosts() -> None:
    pac = generate_pac_content(proxy_host="192.168.1.10", proxy_port=8080, hosts=["chatgpt.com", "claude.ai"])
    assert "chatgpt.com" in pac
    assert "claude.ai" in pac
    assert 'return "DIRECT";' in pac


def test_onboarding_windows_edge_only() -> None:
    assert detect_os_from_ua("Mozilla/5.0 (X11; Linux x86_64)") == "linux"
    html_out = render_setup_html(
        client_os="windows",
        applied_mode="proxy",
        pac_url="http://192.168.1.10:8088/proxy.pac",
        ca_url="http://192.168.1.10:8088/ca.crt",
        last_seen=None,
    )
    assert "ProxyMode=pac_script" in html_out
    assert "--proxy-pac-url=http://192.168.1.10:8088/proxy.pac" in html_out
    assert "client isolation on the AP" in html_out
