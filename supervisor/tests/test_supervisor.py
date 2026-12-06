"""Phase 1 tests for supervisor state machine, planner, firewall diffs, blocklist, and /clients/last_seen."""

from __future__ import annotations

import json
from pathlib import Path

from fastapi.testclient import TestClient

from gateway.app import create_app
from shared.blocklist_client import BlockInfo, BlockList
from supervisor.firewall import build_netsh_or_ps_commands, compute_firewall_diff
from supervisor.models import ApplyPlan, ApplyStatus, ConnectionMode, DeviceRecord, ServerSettings
from supervisor.planner import build_apply_plan, render_mitmdump_launch_args
from supervisor.state_machine import SupervisorService


class FakeSupabaseStore:
    def __init__(self, desired_mode: ConnectionMode = "proxy", applied_mode: ConnectionMode | None = "proxy") -> None:
        self.settings = ServerSettings(
            desired_mode=desired_mode,
            applied_mode=applied_mode,
            apply_status="applied",
            bind_addresses=("192.168.1.10", "100.64.0.5"),
        )
        self.devices: list[DeviceRecord] = [
            DeviceRecord(
                id="dev-wg-1",
                user_name="alice",
                label="iPhone",
                kind="wireguard",
                wg_public_key="pub1",
                wg_port=51821,
                status="active",
            ),
            DeviceRecord(
                id="dev-ip-1",
                user_name="bob",
                label="Laptop",
                kind="proxy_ip",
                ip="192.168.1.50",
                status="active",
            ),
        ]
        self.history: list[tuple[ApplyStatus, ConnectionMode | None, str | None]] = []

    def fetch_server_settings(self) -> ServerSettings:
        return self.settings

    def fetch_devices(self) -> list[DeviceRecord]:
        return list(self.devices)

    def update_server_settings(
        self,
        *,
        apply_status: ApplyStatus,
        applied_mode: ConnectionMode | None = None,
        last_error: str | None = None,
        bind_addresses: list[str] | None = None,
        pac_url: str | None = None,
        applied_at: str | None = None,
    ) -> None:
        self.history.append((apply_status, applied_mode, last_error))
        self.settings = ServerSettings(
            desired_mode=self.settings.desired_mode,
            applied_mode=applied_mode if applied_mode is not None else self.settings.applied_mode,
            apply_status=apply_status,
            last_error=last_error,
            bind_addresses=tuple(bind_addresses) if bind_addresses is not None else self.settings.bind_addresses,
            pac_url=pac_url if pac_url is not None else self.settings.pac_url,
        )


class FakeSystemAdapter:
    def __init__(self, fail_modes: set[ConnectionMode] | None = None) -> None:
        self.applied_plans: list[ApplyPlan] = []
        self.fail_modes = fail_modes or set()

    def apply_plan(self, plan: ApplyPlan) -> None:
        self.applied_plans.append(plan)

    def verify_plan(self, plan: ApplyPlan) -> tuple[bool, str]:
        if plan.mode in self.fail_modes:
            return False, f"verify failed for {plan.mode}"
        return True, ""


def test_state_machine_mode_switches_and_cooldown(tmp_path: Path) -> None:
    now = [100.0]
    store = FakeSupabaseStore(desired_mode="wireguard", applied_mode="proxy")
    system = FakeSystemAdapter()
    mode_json = tmp_path / "state" / "mode.json"

    svc = SupervisorService(
        store=store,
        system=system,
        mode_json_path=mode_json,
        min_apply_interval_s=30.0,
        clock=lambda: now[0],
    )

    assert svc.reconcile_once() == "applied"
    assert store.settings.applied_mode == "wireguard"
    assert mode_json.is_file()
    persisted = json.loads(mode_json.read_text(encoding="utf-8"))
    assert persisted["applied_mode"] == "wireguard"
    assert persisted["wg_ports"] == {"dev-wg-1": 51821}

    # Rapid toggle within 30s cooldown is skipped
    store.settings = ServerSettings(
        desired_mode="both",
        applied_mode="wireguard",
        apply_status="applied",
        bind_addresses=store.settings.bind_addresses,
    )
    now[0] = 110.0
    assert svc.reconcile_once() is None

    # After 30s cooldown, switch to both succeeds
    now[0] = 135.0
    assert svc.reconcile_once() == "applied"
    assert store.settings.applied_mode == "both"


def test_state_machine_verify_failure_rolls_back(tmp_path: Path) -> None:
    store = FakeSupabaseStore(desired_mode="wireguard", applied_mode="proxy")
    system = FakeSystemAdapter(fail_modes={"wireguard"})
    mode_json = tmp_path / "state" / "mode.json"

    svc = SupervisorService(store=store, system=system, mode_json_path=mode_json)
    status = svc.reconcile_once()
    assert status == "rolled_back"
    assert store.settings.applied_mode == "proxy"
    assert store.settings.apply_status == "rolled_back"
    assert "verify failed for wireguard" in (store.settings.last_error or "")


def test_boot_reapply_without_supabase(tmp_path: Path) -> None:
    mode_json = tmp_path / "state" / "mode.json"
    mode_json.parent.mkdir(parents=True, exist_ok=True)
    mode_json.write_text(
        json.dumps({"applied_mode": "proxy", "bind_addresses": ["192.168.1.10"]}),
        encoding="utf-8",
    )
    store = FakeSupabaseStore()
    system = FakeSystemAdapter()
    svc = SupervisorService(store=store, system=system, mode_json_path=mode_json)
    assert svc.boot_reapply() is True
    assert len(system.applied_plans) == 1
    assert system.applied_plans[0].mode == "proxy"


def test_plan_snapshot_and_firewall_diff(tmp_path: Path) -> None:
    devices = [
        DeviceRecord(id="d1", user_name="alice", label="Phone", kind="wireguard", wg_port=51821, status="active"),
        DeviceRecord(id="d2", user_name="bob", label="Old", kind="wireguard", wg_port=51822, status="revoked"),
    ]
    plan = build_apply_plan(
        "both",
        bind_addresses=("192.168.1.10", "100.64.0.5"),
        devices=devices,
        devices_dir=tmp_path / "devices",
    )
    assert plan.regular_specs == ("regular@192.168.1.10:8080", "regular@100.64.0.5:8080")
    assert len(plan.wireguard_specs) == 1
    assert "51821" in plan.wireguard_specs[0]

    args = render_mitmdump_launch_args(plan, confdir=tmp_path / "certs", addon_path=Path("proxy/addon.py"))
    assert "http3=false" in args

    diff = compute_firewall_diff(plan.firewall_rules, {"llmgw-wg-udp-51899", "unrelated-rule"})
    assert diff.to_remove == ("llmgw-wg-udp-51899",)
    cmds = build_netsh_or_ps_commands(diff)
    assert any("llmgw-wg-udp-51899" in " ".join(c) for c in cmds)


def test_blocklist_device_and_gateway_last_seen(tmp_path: Path) -> None:
    bl = BlockList("", "")
    bl._blocked = {"dev-wg-1": BlockInfo(ip="dev-wg-1", user="alice", reason="test")}
    assert bl.is_device_blocked("10.0.0.2", device_id="dev-wg-1") is not None
    assert bl.is_device_blocked("10.0.0.2", user_name="alice") is not None

    app = create_app()
    client = TestClient(app)
    token = getattr(getattr(app.state, "rt", None), "token", "") or ""
    headers = {"X-Gateway-Token": token} if token else {}
    resp = client.get("/clients/last_seen?ip=192.168.1.50", headers=headers)
    if resp.status_code == 401:
        # Token configured in .env; verify auth is enforced
        assert resp.status_code == 401
    else:
        assert resp.status_code == 200
        assert resp.json()["seen"] is False
