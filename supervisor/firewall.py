"""Deterministic Windows Firewall rule diffing and application."""

from __future__ import annotations

import subprocess
from dataclasses import dataclass

from supervisor.models import FirewallRuleSpec

RULE_PREFIX = "llmgw-"


@dataclass(slots=True, frozen=True)
class FirewallDiff:
    """Computed firewall changeset."""

    to_add: tuple[FirewallRuleSpec, ...]
    to_remove: tuple[str, ...]


def compute_firewall_diff(
    desired: tuple[FirewallRuleSpec, ...] | list[FirewallRuleSpec],
    existing_rule_names: set[str] | list[str],
) -> FirewallDiff:
    """Compute which llmgw-* firewall rules to add/update and which to remove."""
    desired_names = {r.name for r in desired}
    existing_llmgw = {n for n in existing_rule_names if n.startswith(RULE_PREFIX)}
    to_remove = tuple(sorted(existing_llmgw - desired_names))
    to_add = tuple(sorted(desired, key=lambda r: r.name))
    return FirewallDiff(to_add=to_add, to_remove=to_remove)


def get_active_network_profile() -> str | None:
    """Query Get-NetConnectionProfile and return the active NetworkCategory (Private/Domain/Public)."""
    res = subprocess.run(
        [
            "powershell",
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            "(Get-NetConnectionProfile | Select-Object -First 1 -ExpandProperty NetworkCategory)",
        ],
        capture_output=True,
        text=True,
        encoding="utf-8",
    )
    if res.returncode != 0:
        return None
    cat = (res.stdout or "").strip()
    return cat if cat in ("Private", "Domain", "Public") else None


def build_netsh_or_ps_commands(diff: FirewallDiff, *, profile: str = "Any") -> list[list[str]]:
    """Build fixed PowerShell NetSecurity commands for the firewall diff."""
    cmds: list[list[str]] = []
    for name in diff.to_remove:
        cmds.append(
            [
                "powershell",
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                f"Remove-NetFirewallRule -DisplayName '{name}' -ErrorAction SilentlyContinue",
            ]
        )
    for rule in diff.to_add:
        remotes = ",".join(rule.remote_addresses) if rule.remote_addresses else "Any"
        ps = (
            f"Remove-NetFirewallRule -DisplayName '{rule.name}' -ErrorAction SilentlyContinue; "
            f"New-NetFirewallRule -DisplayName '{rule.name}' -Direction Inbound -Action Allow "
            f"-Protocol {rule.protocol} -LocalPort {rule.port} -RemoteAddress {remotes} "
            f"-Profile {profile} -Enabled True | Out-Null"
        )
        cmds.append(["powershell", "-NoProfile", "-NonInteractive", "-Command", ps])
    return cmds


def apply_firewall_diff(diff: FirewallDiff, *, dry_run: bool = False) -> list[list[str]]:
    """Execute firewall rule updates using fixed PowerShell templates."""
    cmds = build_netsh_or_ps_commands(diff)
    if dry_run:
        return cmds
    for cmd in cmds:
        subprocess.run(cmd, check=True, capture_output=True, text=True, encoding="utf-8")
    return cmds
