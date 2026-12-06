"""Supervisor state machine: poll/reconcile, boot re-apply, verify, and rollback."""

from __future__ import annotations

import json
import logging
import time
from pathlib import Path
from typing import Any, Callable, Protocol

from supervisor.models import (
    ApplyPlan,
    ApplyStatus,
    ConnectionMode,
    DeviceRecord,
    ServerSettings,
    sanitize_error,
    utc_now_iso,
    validate_mode,
)
from supervisor.planner import build_apply_plan

logger = logging.getLogger("supervisor.state_machine")

DEFAULT_MODE_JSON_PATH = Path(r"C:\ProgramData\llmgw\state\mode.json")


class SupabaseStore(Protocol):
    """Abstract Supabase client interface for testability."""

    def fetch_server_settings(self) -> ServerSettings: ...
    def fetch_devices(self) -> list[DeviceRecord]: ...
    def update_server_settings(
        self,
        *,
        apply_status: ApplyStatus,
        applied_mode: ConnectionMode | None = None,
        last_error: str | None = None,
        bind_addresses: list[str] | None = None,
        pac_url: str | None = None,
        applied_at: str | None = None,
    ) -> None: ...


class SystemAdapter(Protocol):
    """Abstract OS/service side-effect adapter for testability."""

    def apply_plan(self, plan: ApplyPlan) -> None: ...
    def verify_plan(self, plan: ApplyPlan) -> tuple[bool, str]: ...


def load_mode_json(path: Path = DEFAULT_MODE_JSON_PATH) -> dict[str, Any] | None:
    """Load persisted mode.json if present and valid."""
    if not path.is_file():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else None
    except Exception as exc:
        logger.warning("Failed to read %s: %s", path, exc)
        return None


def save_mode_json(plan: ApplyPlan, path: Path = DEFAULT_MODE_JSON_PATH) -> None:
    """Atomically persist mode.json to ProgramData."""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(plan.to_mode_json(), indent=2), encoding="utf-8")
    tmp.replace(path)


class SupervisorService:
    """Reconciles server_settings.desired_mode with the local proxy/firewall state."""

    def __init__(
        self,
        *,
        store: SupabaseStore,
        system: SystemAdapter,
        mode_json_path: Path = DEFAULT_MODE_JSON_PATH,
        default_bind_addresses: tuple[str, ...] = ("127.0.0.1",),
        allowed_cidrs: tuple[str, ...] = ("192.168.0.0/16", "10.0.0.0/8", "100.64.0.0/10"),
        proxy_port: int = 8080,
        pac_port: int = 8088,
        wg_endpoint: str = "",
        min_apply_interval_s: float = 30.0,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.store = store
        self.system = system
        self.mode_json_path = mode_json_path
        self.default_bind_addresses = default_bind_addresses
        self.allowed_cidrs = allowed_cidrs
        self.proxy_port = proxy_port
        self.pac_port = pac_port
        self.wg_endpoint = wg_endpoint
        self.min_apply_interval_s = min_apply_interval_s
        self._clock = clock
        self._last_apply_ts: float | None = None

    def boot_reapply(self, devices: list[DeviceRecord] | None = None) -> bool:
        """Re-apply the last persisted mode.json at boot even if Supabase is unreachable."""
        persisted = load_mode_json(self.mode_json_path)
        if not persisted or "applied_mode" not in persisted:
            return False
        try:
            mode = validate_mode(persisted["applied_mode"])
            addrs = persisted.get("bind_addresses") or list(self.default_bind_addresses)
            devs = devices if devices is not None else []
            plan = build_apply_plan(
                mode,
                bind_addresses=addrs,
                devices=devs,
                allowed_cidrs=self.allowed_cidrs,
                proxy_port=self.proxy_port,
                pac_port=self.pac_port,
                wg_endpoint=self.wg_endpoint,
            )
            self.system.apply_plan(plan)
            ok, err = self.system.verify_plan(plan)
            if not ok:
                logger.error("Boot re-apply verification failed: %s", err)
                return False
            save_mode_json(plan, self.mode_json_path)
            return True
        except Exception as exc:
            logger.error("Boot re-apply failed: %s", exc)
            return False

    def reconcile_once(self) -> ApplyStatus | None:
        """Poll server_settings and apply desired_mode if needed. Returns new status or None."""
        settings = self.store.fetch_server_settings()
        desired = validate_mode(settings.desired_mode)
        applied = validate_mode(settings.applied_mode) if settings.applied_mode else None

        if desired == applied and settings.apply_status == "applied":
            return None

        now = self._clock()
        if self._last_apply_ts is not None and (now - self._last_apply_ts) < self.min_apply_interval_s:
            logger.info("Skipping apply: within %.1fs cooldown", self.min_apply_interval_s)
            return None

        self._last_apply_ts = now
        devices = self.store.fetch_devices()
        bind_addrs = settings.bind_addresses or self.default_bind_addresses

        self.store.update_server_settings(apply_status="pending", last_error=None)

        plan = build_apply_plan(
            desired,
            bind_addresses=bind_addrs,
            devices=devices,
            allowed_cidrs=self.allowed_cidrs,
            proxy_port=self.proxy_port,
            pac_port=self.pac_port,
            wg_endpoint=self.wg_endpoint,
        )

        try:
            self.system.apply_plan(plan)
            ok, verify_err = self.system.verify_plan(plan)
            if not ok:
                raise RuntimeError(verify_err or "verification_failed")
            save_mode_json(plan, self.mode_json_path)
            self.store.update_server_settings(
                apply_status="applied",
                applied_mode=plan.mode,
                last_error=None,
                bind_addresses=list(plan.bind_addresses),
                pac_url=plan.pac_url,
                applied_at=utc_now_iso(),
            )
            return "applied"
        except Exception as exc:
            err_msg = sanitize_error(exc)
            logger.error("Apply failed for mode=%s: %s", desired, err_msg)
            if applied is not None:
                try:
                    rollback_plan = build_apply_plan(
                        applied,
                        bind_addresses=bind_addrs,
                        devices=devices,
                        allowed_cidrs=self.allowed_cidrs,
                        proxy_port=self.proxy_port,
                        pac_port=self.pac_port,
                        wg_endpoint=self.wg_endpoint,
                    )
                    self.system.apply_plan(rollback_plan)
                    rb_ok, _ = self.system.verify_plan(rollback_plan)
                    if rb_ok:
                        save_mode_json(rollback_plan, self.mode_json_path)
                        self.store.update_server_settings(
                            apply_status="rolled_back",
                            applied_mode=applied,
                            last_error=err_msg,
                        )
                        return "rolled_back"
                except Exception as rb_exc:
                    err_msg = sanitize_error(f"{err_msg}; rollback_failed: {rb_exc}")

            self.store.update_server_settings(
                apply_status="failed",
                last_error=err_msg,
            )
            return "failed"
