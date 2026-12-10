"""Live DPDP feature toggle & mask-mode sync from Supabase app_settings."""

from __future__ import annotations

import json
import logging
import os
import threading
import time
from pathlib import Path
from typing import Any

from shared.supabase_rest import RestClient, RestError
from dpdp_gateway.schemas import DPDPConfigState, MaskMode

logger = logging.getLogger("dpdp_gateway.settings_sync")

DEFAULT_SETTINGS_CACHE = Path("data/dpdp/settings.json")


def _parse_bool(val: Any, default: bool = True) -> bool:
    if isinstance(val, bool):
        return val
    if isinstance(val, (int, float)):
        return bool(val)
    if isinstance(val, str):
        low = val.strip().lower()
        if low in ("true", "1", "yes", "on"):
            return True
        if low in ("false", "0", "no", "off"):
            return False
    return default


def _parse_mask_mode(val: Any, default: MaskMode = "MASK") -> MaskMode:
    if isinstance(val, str):
        up = val.strip().upper().strip('"')
        if up in ("MASK", "TOKENIZE"):
            return up  # type: ignore[return-value]
    return default


class DPDPSettingsStore:
    """Thread-safe DPDP settings store backed by Supabase app_settings + local JSON cache."""

    def __init__(
        self,
        *,
        supabase_url: str = "",
        supabase_key: str = "",
        cache_path: Path | str | None = None,
        poll_interval_s: float = 3.0,
    ) -> None:
        self.supabase_url = supabase_url.strip()
        self.supabase_key = supabase_key.strip()
        self.cache_path = Path(cache_path) if cache_path else DEFAULT_SETTINGS_CACHE
        self.poll_interval_s = max(1.0, float(poll_interval_s))

        self._lock = threading.Lock()
        default_enabled = _parse_bool(os.getenv("DPDP_ENABLED"), True)
        default_mode: MaskMode = _parse_mask_mode(os.getenv("DPDP_MASK_MODE"), "MASK")
        self._state = DPDPConfigState(
            dpdp_enabled=default_enabled,
            dpdp_mask_mode=default_mode,
            source="default",
        )
        self._load_cache()

        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._client: RestClient | None = (
            RestClient(self.supabase_url, self.supabase_key, timeout=5.0)
            if (self.supabase_url and self.supabase_key)
            else None
        )

    def _load_cache(self) -> None:
        if not self.cache_path.is_file():
            return
        try:
            raw = json.loads(self.cache_path.read_text(encoding="utf-8"))
            if isinstance(raw, dict):
                self._state = DPDPConfigState(
                    dpdp_enabled=_parse_bool(raw.get("dpdp_enabled"), True),
                    dpdp_mask_mode=_parse_mask_mode(raw.get("dpdp_mask_mode"), "MASK"),
                    updated_at=raw.get("updated_at"),
                    source="cache",
                )
        except Exception:
            pass

    def _save_cache(self, state: DPDPConfigState) -> None:
        try:
            self.cache_path.parent.mkdir(parents=True, exist_ok=True)
            self.cache_path.write_text(
                json.dumps(state.model_dump(), indent=2),
                encoding="utf-8",
            )
        except OSError:
            pass

    def get(self) -> DPDPConfigState:
        with self._lock:
            return self._state.model_copy()

    def update_local(
        self,
        *,
        dpdp_enabled: bool | None = None,
        dpdp_mask_mode: MaskMode | None = None,
        source: str = "api",
    ) -> DPDPConfigState:
        with self._lock:
            cur = self._state
            next_state = DPDPConfigState(
                dpdp_enabled=cur.dpdp_enabled if dpdp_enabled is None else bool(dpdp_enabled),
                dpdp_mask_mode=cur.dpdp_mask_mode if dpdp_mask_mode is None else _parse_mask_mode(dpdp_mask_mode),
                updated_at=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                source=source,
            )
            self._state = next_state
        self._save_cache(next_state)
        return next_state

    def refresh_once(self) -> bool:
        if self._client is None:
            return False
        try:
            rows = self._client.select(
                "app_settings",
                columns="key,value,updated_at",
                params={"key": "in.(dpdp_enabled,dpdp_mask_mode)"},
            )
        except RestError as exc:
            logger.debug("Supabase app_settings poll failed: %s", exc)
            return False

        if not rows:
            return False

        enabled: bool | None = None
        mode: MaskMode | None = None
        latest_ts: str | None = None
        for row in rows:
            key = row.get("key")
            val = row.get("value")
            if key == "dpdp_enabled":
                enabled = _parse_bool(val, True)
            elif key == "dpdp_mask_mode":
                mode = _parse_mask_mode(val, "MASK")
            ts = row.get("updated_at")
            if isinstance(ts, str) and (latest_ts is None or ts > latest_ts):
                latest_ts = ts

        with self._lock:
            cur = self._state
            next_state = DPDPConfigState(
                dpdp_enabled=cur.dpdp_enabled if enabled is None else enabled,
                dpdp_mask_mode=cur.dpdp_mask_mode if mode is None else mode,
                updated_at=latest_ts or cur.updated_at,
                source="supabase",
            )
            changed = (
                next_state.dpdp_enabled != cur.dpdp_enabled
                or next_state.dpdp_mask_mode != cur.dpdp_mask_mode
            )
            self._state = next_state
        if changed:
            logger.info(
                "DPDP settings updated from Supabase | enabled=%s | mask_mode=%s",
                next_state.dpdp_enabled,
                next_state.dpdp_mask_mode,
            )
            self._save_cache(next_state)
        return True

    def start(self) -> DPDPSettingsStore:
        if self._client is None or self._thread is not None:
            return self
        self.refresh_once()
        self._stop.clear()
        self._thread = threading.Thread(target=self._loop, name="dpdp-settings-sync", daemon=True)
        self._thread.start()
        return self

    def _loop(self) -> None:
        while not self._stop.wait(self.poll_interval_s):
            self.refresh_once()

    def stop(self) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=2.0)
            self._thread = None
        if self._client is not None:
            self._client.close()
