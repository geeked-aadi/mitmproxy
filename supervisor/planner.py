"""Deterministic plan builder for supervisor mode switches."""

from __future__ import annotations

from pathlib import Path

from supervisor.models import (
    ApplyPlan,
    ConnectionMode,
    DeviceRecord,
    FirewallRuleSpec,
    validate_mode,
)

DEFAULT_DEVICES_DIR = Path(r"C:\ProgramData\llmgw\devices")


def build_apply_plan(
    mode: ConnectionMode | str,
    *,
    bind_addresses: tuple[str, ...] | list[str],
    devices: list[DeviceRecord] | tuple[DeviceRecord, ...],
    allowed_cidrs: tuple[str, ...] | list[str] = ("192.168.0.0/16", "10.0.0.0/8", "100.64.0.0/10"),
    proxy_port: int = 8080,
    pac_port: int = 8088,
    wg_endpoint: str = "",
    pac_url: str = "",
    ca_url: str = "",
    devices_dir: Path = DEFAULT_DEVICES_DIR,
) -> ApplyPlan:
    """Build an immutable ApplyPlan from validated mode and local configuration."""
    valid_mode = validate_mode(mode)
    clean_addrs = tuple(str(a).strip() for a in bind_addresses if str(a).strip())
    if not clean_addrs:
        clean_addrs = ("127.0.0.1",)
    clean_cidrs = tuple(str(c).strip() for c in allowed_cidrs if str(c).strip())

    regular_specs: list[str] = []
    wireguard_specs: list[str] = []
    wg_ports: dict[str, int] = {}
    fw_rules: list[FirewallRuleSpec] = []

    if valid_mode in ("proxy", "both"):
        for addr in clean_addrs:
            regular_specs.append(f"regular@{addr}:{proxy_port}")
        fw_rules.append(
            FirewallRuleSpec(
                name=f"llmgw-proxy-tcp-{proxy_port}",
                protocol="TCP",
                port=proxy_port,
                remote_addresses=clean_cidrs,
                description="Prompt Injection Gateway HTTP/HTTPS proxy (LAN/Tailnet)",
            )
        )
        fw_rules.append(
            FirewallRuleSpec(
                name=f"llmgw-onboarding-tcp-{pac_port}",
                protocol="TCP",
                port=pac_port,
                remote_addresses=clean_cidrs,
                description="Prompt Injection Gateway PAC/Onboarding server (LAN/Tailnet)",
            )
        )

    if valid_mode in ("wireguard", "both"):
        active_wg = sorted(
            (d for d in devices if d.kind == "wireguard" and d.status == "active" and d.wg_port),
            key=lambda d: d.id,
        )
        for dev in active_wg:
            assert dev.wg_port is not None
            conf_path = devices_dir / dev.id / "wg.conf"
            wireguard_specs.append(f"wireguard:{conf_path}@{dev.wg_port}")
            wg_ports[dev.id] = dev.wg_port
            fw_rules.append(
                FirewallRuleSpec(
                    name=f"llmgw-wg-udp-{dev.wg_port}",
                    protocol="UDP",
                    port=dev.wg_port,
                    remote_addresses=("Any",),
                    description=f"Prompt Injection Gateway WireGuard tunnel for device {dev.id}",
                )
            )

    resolved_pac = pac_url or f"http://{clean_addrs[0]}:{pac_port}/proxy.pac"
    resolved_ca = ca_url or f"http://{clean_addrs[0]}:{pac_port}/ca.crt"

    return ApplyPlan(
        mode=valid_mode,
        bind_addresses=clean_addrs,
        regular_specs=tuple(regular_specs),
        wireguard_specs=tuple(wireguard_specs),
        firewall_rules=tuple(fw_rules),
        pac_url=resolved_pac,
        ca_url=resolved_ca,
        wg_endpoint=wg_endpoint,
        wg_ports=wg_ports,
    )


def render_mitmdump_launch_args(
    plan: ApplyPlan,
    *,
    confdir: Path,
    addon_path: Path,
    flow_detail: int = 0,
    allow_hosts: tuple[str, ...] = (),
) -> list[str]:
    """Render fixed-template mitmdump CLI arguments for the given ApplyPlan."""
    args: list[str] = []
    for spec in plan.regular_specs:
        args.extend(["--mode", spec])
    for spec in plan.wireguard_specs:
        args.extend(["--mode", spec])
    if plan.wireguard_specs:
        # Disable HTTP/3 (QUIC over UDP 443) for tunnel clients so traffic stays on TCP/TLS.
        args.extend(["--set", "http3=false"])
    args.extend(
        [
            "--set",
            f"confdir={confdir}",
            "--set",
            f"flow_detail={flow_detail}",
            "-s",
            str(addon_path),
        ]
    )
    for host in allow_hosts:
        args.extend(["--allow-hosts", host])
    return args
