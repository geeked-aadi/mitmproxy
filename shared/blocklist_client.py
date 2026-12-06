"""In-memory block list for the proxy, backed by Supabase.

Frozen interface (see ``CONTRACT_CHANGE.md`` for the details this file fills in)::

    bl = BlockList(url, key, users_yaml).start()
    bl.is_blocked(ip) -> BlockInfo | None
    bl.user_for(ip) -> str | None

Behaviour
    * Loads ``config/users.yaml`` at start for the IP -> user fallback, and reloads it
      when the file's mtime changes.
    * Keeps the active ``blocked_users`` rows in memory. A poll loop refreshes them
      every ``poll_interval_s`` seconds; a Realtime (Phoenix) websocket applies
      INSERT/UPDATE/DELETE as they happen.
    * If Supabase is unreachable, the last known block list is kept. A failed poll
      never clears the list, so an outage cannot silently unblock anyone.
    * ``user_for`` consults the live block rows first (they carry the mapped user from
      the sync worker), then users.yaml, and never blocks on I/O.

The realtime connection is optional: if ``websockets`` is not installed (or the
socket cannot be opened), the poll loop alone is used and a warning-free single log
line records the downgrade. Detection of a block therefore always lands within one
poll interval, which is the acceptance gate.
"""

from __future__ import annotations

import json
import logging
import threading
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

logger = logging.getLogger("shared.blocklist")

DEFAULT_POLL_INTERVAL_S = 15.0
DEFAULT_REFRESH_TIMEOUT_S = 5.0
REALTIME_HEARTBEAT_S = 25.0
REALTIME_RECV_TIMEOUT_S = 1.0


@dataclass(slots=True, frozen=True)
class BlockInfo:
    """Why an IP is blocked. Matches the proxy's expectations."""

    ip: str
    reason: str = "blocked by administrator"
    user: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {"ip": self.ip, "reason": self.reason, "user": self.user}


def _load_users_yaml(path: str | Path | None) -> dict[str, str]:
    if not path:
        return {}
    users_path = Path(path)
    if not users_path.is_file():
        return {}
    try:
        import yaml

        raw = yaml.safe_load(users_path.read_text(encoding="utf-8")) or {}
    except Exception as exc:  # noqa: BLE001 - a bad YAML must not stop the proxy
        logger.warning("users.yaml could not be parsed (%s); continuing without it", exc)
        return {}
    source = raw.get("users", raw) if isinstance(raw.get("users"), dict) else raw
    if not isinstance(source, dict):
        return {}
    mapping: dict[str, str] = {}
    for ip, value in source.items():
        if isinstance(value, str):
            mapping[str(ip).strip()] = value
        elif isinstance(value, dict) and value.get("name"):
            mapping[str(ip).strip()] = str(value["name"])
    return mapping


def _ws_url(base_url: str, api_key: str) -> str:
    base = base_url.rstrip("/")
    if base.startswith("https://"):
        base = "wss://" + base[len("https://") :]
    elif base.startswith("http://"):
        base = "ws://" + base[len("http://") :]
    elif not base.startswith(("ws://", "wss://")):
        base = "wss://" + base
    return f"{base}/realtime/v1/websocket?apikey={api_key}&vsn=1.0.0"


class RealtimeBlockList:
    """Minimal Supabase Realtime (Phoenix channels v1) subscriber for blocked_users.

    Only what the block list needs: join the table's channel, apply
    ``postgres_changes`` payloads, send heartbeats, reconnect with backoff. Every
    outbound message and every applied event is funnelled through the owner's
    ``apply_*`` callbacks, which makes the parser testable without a socket.
    """

    def __init__(
        self,
        url: str,
        key: str,
        *,
        table: str = "blocked_users",
        on_insert: Callable[[Mapping[str, Any]], None],
        on_update: Callable[[Mapping[str, Any]], None],
        on_delete: Callable[[Mapping[str, Any]], None],
        connect: Callable[..., Any] | None = None,
        stop_event: threading.Event | None = None,
        heartbeat_s: float = REALTIME_HEARTBEAT_S,
    ) -> None:
        self.ws_url = _ws_url(url, key)
        self.api_key = key
        self.table = table
        self.topic = f"realtime:public:{table}"
        self._on_insert = on_insert
        self._on_update = on_update
        self._on_delete = on_delete
        self._connect = connect
        self._stop = stop_event or threading.Event()
        self._heartbeat_s = heartbeat_s
        self._ref = 0
        self.connected = False
        self.joined = False
        self.last_error = ""

    def _next_ref(self) -> str:
        self._ref += 1
        return str(self._ref)

    def _join_message(self) -> str:
        return json.dumps(
            {
                "topic": self.topic,
                "event": "phx_join",
                "payload": {
                    "config": {
                        "broadcast": {"self": False},
                        "presence": {"key": ""},
                        "postgres_changes": [
                            {"event": "*", "schema": "public", "table": self.table}
                        ],
                    }
                },
                "ref": self._next_ref(),
                "join_ref": self._next_ref(),
            }
        )

    def _heartbeat_message(self) -> str:
        return json.dumps(
            {"topic": "phoenix", "event": "heartbeat", "payload": {}, "ref": self._next_ref()}
        )

    def handle_message(self, raw: str | bytes) -> None:
        """Apply one websocket frame. Public for tests."""
        text = raw.decode("utf-8") if isinstance(raw, bytes) else raw
        try:
            message = json.loads(text)
        except json.JSONDecodeError:
            logger.debug("realtime: ignoring non-JSON frame")
            return
        if not isinstance(message, dict):
            return
        event = message.get("event")
        payload = message.get("payload") or {}
        if event == "phx_reply" and isinstance(payload, dict):
            if payload.get("status") == "ok":
                self.joined = True
                logger.info("realtime: joined %s", self.topic)
            else:
                self.last_error = str(payload.get("response") or payload)
                logger.warning("realtime: join rejected: %s", self.last_error)
            return
        if event == "phx_error":
            self.last_error = "channel error"
            self.joined = False
            return
        if event != "postgres_changes":
            return
        data = payload.get("data", payload) if isinstance(payload, dict) else {}
        if not isinstance(data, dict):
            return
        table = data.get("table") or payload.get("table")
        if table and table != self.table:
            return
        record = data.get("record") or payload.get("record")
        old_record = data.get("old_record") or payload.get("old_record") or {}
        change = data.get("type") or data.get("event") or payload.get("type")
        if not isinstance(record, dict) and not isinstance(old_record, dict):
            return
        if change == "DELETE":
            self._on_delete(old_record if isinstance(old_record, dict) else {})
        elif change == "UPDATE":
            if isinstance(record, dict):
                self._on_update(record)
        elif change == "INSERT":
            if isinstance(record, dict):
                self._on_insert(record)

    def run(self) -> None:
        """Blocking loop; run in a daemon thread."""
        backoff = 2.0
        while not self._stop.is_set():
            if self._connect is None:
                try:
                    from websockets.sync.client import connect as ws_connect
                except ModuleNotFoundError:
                    logger.info("realtime: websockets not installed; poll only")
                    return
                self._connect = ws_connect
            try:
                with self._connect(
                    self.ws_url,
                    additional_headers={
                        "apikey": self.api_key,
                        "Authorization": f"Bearer {self.api_key}",
                    },
                    open_timeout=10,
                    close_timeout=3,
                    max_size=2**20,
                ) as socket:
                    self.connected = True
                    self.last_error = ""
                    logger.info("realtime: connected to %s", self.topic)
                    socket.send(self._join_message())
                    backoff = 2.0
                    last_heartbeat = time.monotonic()
                    while not self._stop.is_set():
                        if time.monotonic() - last_heartbeat >= self._heartbeat_s:
                            socket.send(self._heartbeat_message())
                            last_heartbeat = time.monotonic()
                        try:
                            frame = socket.recv(timeout=REALTIME_RECV_TIMEOUT_S)
                        except TimeoutError:
                            continue
                        if frame is None:
                            break
                        self.handle_message(frame)
            except Exception as exc:  # noqa: BLE001 - reconnect on any socket failure
                self.last_error = str(exc)
                self.connected = False
                self.joined = False
                if self._stop.is_set():
                    return
                logger.info("realtime: disconnected (%s); retrying in %.0fs", exc, backoff)
                self._stop.wait(backoff)
                backoff = min(60.0, backoff * 2)
        self.connected = False


class BlockList:
    """Frozen block-list interface consumed by the proxy."""

    def __init__(
        self,
        url: str,
        key: str,
        users_yaml: str | Path | None = None,
        *,
        poll_interval_s: float = DEFAULT_POLL_INTERVAL_S,
        refresh_timeout_s: float = DEFAULT_REFRESH_TIMEOUT_S,
        realtime: bool = True,
        client: Any | None = None,
        realtime_connect: Callable[..., Any] | None = None,
    ) -> None:
        self.url = (url or "").rstrip("/")
        self.key = key or ""
        self.users_yaml = Path(users_yaml) if users_yaml else None
        self.poll_interval_s = poll_interval_s
        self.refresh_timeout_s = refresh_timeout_s
        self._realtime_enabled = realtime and bool(self.url and self.key)
        self._client = client
        self._owns_client = client is None
        self._lock = threading.RLock()
        self._blocked: dict[str, BlockInfo] = {}
        self._users: dict[str, str] = _load_users_yaml(self.users_yaml)
        self._users_mtime: float | None = self._users_mtime_now()
        self._stop = threading.Event()
        self._threads: list[threading.Thread] = []
        self._realtime: RealtimeBlockList | None = None
        self._last_poll_ok = False
        self._last_poll_at: float | None = None
        self._refresh_count = 0
        self._realtime_connect = realtime_connect
        self._started = False

    # -- lifecycle ----------------------------------------------------------
    def start(self) -> BlockList:
        """Load users.yaml, do one best-effort refresh, then start the loops."""
        if self._started:
            return self
        self._started = True
        self.reload_users()
        if self.url and self.key:
            try:
                self.refresh()
            except Exception as exc:  # noqa: BLE001 - start must never raise
                logger.info("blocklist: initial refresh failed (%s); starting empty", exc)
            self._spawn(self._poll_loop, "blocklist-poll")
            if self._realtime_enabled:
                realtime = RealtimeBlockList(
                    self.url,
                    self.key,
                    on_insert=self._on_realtime_change,
                    on_update=self._on_realtime_change,
                    on_delete=self._on_realtime_delete,
                    connect=self._realtime_connect,
                    stop_event=self._stop,
                )
                self._realtime = realtime
                self._spawn(realtime.run, "blocklist-realtime")
        return self

    def _spawn(self, target: Callable[[], None], name: str) -> None:
        thread = threading.Thread(target=target, name=name, daemon=True)
        thread.start()
        self._threads.append(thread)

    def stop(self) -> None:
        self._stop.set()
        for thread in self._threads:
            thread.join(timeout=2.0)
        self._threads.clear()
        if self._owns_client and self._client is not None:
            try:
                self._client.close()
            except Exception:  # noqa: BLE001
                pass
            self._client = None
        self._started = False

    def __enter__(self) -> BlockList:
        return self.start()

    def __exit__(self, *exc: object) -> None:
        self.stop()

    # -- users.yaml ---------------------------------------------------------
    def _users_mtime_now(self) -> float | None:
        if self.users_yaml is None:
            return None
        try:
            return self.users_yaml.stat().st_mtime
        except OSError:
            return None

    def reload_users(self) -> dict[str, str]:
        """Reload the YAML mapping if it changed since last read."""
        mtime = self._users_mtime_now()
        if mtime is not None and mtime == self._users_mtime:
            return dict(self._users)
        mapping = _load_users_yaml(self.users_yaml)
        with self._lock:
            if mapping or self._users_mtime is None:
                self._users = mapping
            self._users_mtime = mtime
            return dict(self._users)

    # -- reads --------------------------------------------------------------
    def is_blocked(self, ip: str) -> BlockInfo | None:
        with self._lock:
            return self._blocked.get(ip)

    def is_device_blocked(
        self,
        ip: str,
        *,
        device_id: str | None = None,
        user_name: str | None = None,
    ) -> BlockInfo | None:
        """Check block status by IP, device_id, or resolved user_name (covers proxy_ip and wireguard)."""
        with self._lock:
            if ip in self._blocked:
                return self._blocked[ip]
            if device_id and device_id in self._blocked:
                return self._blocked[device_id]
            if user_name:
                for info in self._blocked.values():
                    if info.user == user_name:
                        return info
            return None

    def user_for(self, ip: str) -> str | None:
        with self._lock:
            blocked = self._blocked.get(ip)
            if blocked is not None and blocked.user:
                return blocked.user
            return self._users.get(ip)

    def blocked_count(self) -> int:
        with self._lock:
            return len(self._blocked)

    def snapshot(self) -> dict[str, BlockInfo]:
        with self._lock:
            return dict(self._blocked)

    def status(self) -> dict[str, Any]:
        with self._lock:
            return {
                "blocked": len(self._blocked),
                "users": len(self._users),
                "last_poll_ok": self._last_poll_ok,
                "last_poll_at": self._last_poll_at,
                "refreshes": self._refresh_count,
                "realtime_connected": bool(self._realtime and self._realtime.connected),
                "realtime_joined": bool(self._realtime and self._realtime.joined),
                "realtime_error": self._realtime.last_error if self._realtime else "",
                "url_configured": bool(self.url and self.key),
            }

    # -- polling ------------------------------------------------------------
    def _http_client(self) -> Any:
        if self._client is None:
            import httpx

            self._client = httpx.Client(timeout=self.refresh_timeout_s)
        return self._client

    def _fetch_blocked(self) -> list[dict[str, Any]] | None:
        if not (self.url and self.key):
            return []
        response = self._http_client().get(
            f"{self.url}/rest/v1/blocked_users",
            params={"select": "ip,user,reason,active", "active": "eq.true", "limit": "10000"},
            headers={
                "apikey": self.key,
                "Authorization": f"Bearer {self.key}",
                "Accept": "application/json",
            },
        )
        if response.status_code >= 400:
            raise RuntimeError(f"blocked_users poll -> HTTP {response.status_code}")
        data = response.json()
        if not isinstance(data, list):
            raise RuntimeError("blocked_users poll returned non-array")
        return data

    def refresh(self) -> int:
        """Fetch the active block list. On failure the last known list is kept."""
        try:
            rows = self._fetch_blocked()
        except Exception as exc:  # noqa: BLE001 - outage path
            with self._lock:
                self._last_poll_ok = False
                self._last_poll_at = time.time()
            logger.info("blocklist: poll failed (%s); keeping %d blocks", exc, self.blocked_count())
            raise
        assert rows is not None
        replacement: dict[str, BlockInfo] = {}
        for row in rows:
            ip = str(row.get("ip") or "").strip()
            if not ip:
                continue
            if row.get("active") is False:
                continue
            replacement[ip] = BlockInfo(
                ip=ip,
                reason=str(row.get("reason") or "blocked by administrator"),
                user=(str(row["user"]) if row.get("user") else self._users.get(ip)),
            )
        with self._lock:
            self._blocked = replacement
            self._last_poll_ok = True
            self._last_poll_at = time.time()
            self._refresh_count += 1
        return len(replacement)

    def _poll_loop(self) -> None:
        while not self._stop.is_set():
            try:
                self.refresh()
            except Exception:  # noqa: BLE001 - already logged
                pass
            self.reload_users()
            self._stop.wait(self.poll_interval_s)

    # -- realtime callbacks -------------------------------------------------
    def _on_realtime_change(self, record: Mapping[str, Any]) -> None:
        ip = str(record.get("ip") or "").strip()
        if not ip:
            return
        active = record.get("active", True)
        with self._lock:
            if active is False:
                self._blocked.pop(ip, None)
                return
            self._blocked[ip] = BlockInfo(
                ip=ip,
                reason=str(record.get("reason") or "blocked by administrator"),
                user=(str(record["user"]) if record.get("user") else self._users.get(ip)),
            )
        logger.info("blocklist: realtime change for %s (%s)", ip, record.get("reason", ""))

    def _on_realtime_delete(self, record: Mapping[str, Any]) -> None:
        ip = str(record.get("ip") or "").strip()
        if not ip:
            return
        with self._lock:
            self._blocked.pop(ip, None)
        logger.info("blocklist: realtime delete for %s", ip)

    # -- test helpers -------------------------------------------------------
    def apply_rows(self, rows: list[Mapping[str, Any]]) -> None:
        """Apply a poll payload directly (used by tests and fake Supabase)."""
        replacement: dict[str, BlockInfo] = {}
        for row in rows:
            ip = str(row.get("ip") or "").strip()
            if ip and row.get("active", True) is not False:
                replacement[ip] = BlockInfo(
                    ip=ip,
                    reason=str(row.get("reason") or "blocked by administrator"),
                    user=(str(row["user"]) if row.get("user") else self._users.get(ip)),
                )
        with self._lock:
            self._blocked = replacement
            self._last_poll_ok = True
            self._last_poll_at = time.time()
            self._refresh_count += 1

    def set_blocked(self, ip: str, reason: str = "blocked by administrator", user: str | None = None) -> None:
        """Directly mark an IP blocked (fake Supabase convenience)."""
        with self._lock:
            self._blocked[ip] = BlockInfo(ip=ip, reason=reason, user=user or self._users.get(ip))
