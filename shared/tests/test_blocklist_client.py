"""Tests for shared.blocklist_client against a fake Supabase.

The fake implements the two things the client uses: a PostgREST GET on
blocked_users and a Realtime websocket. It lets the suite prove the contract
without a network or a Supabase project.
"""

from __future__ import annotations

import json
import threading
import time
from collections.abc import Iterator
from pathlib import Path

import pytest

from shared.blocklist_client import BlockInfo, BlockList, RealtimeBlockList, _load_users_yaml


# ---------------------------------------------------------------------------
# Fakes
# ---------------------------------------------------------------------------


class FakeResponse:
    def __init__(self, status_code: int, payload: object) -> None:
        self.status_code = status_code
        self._payload = payload
        self.text = json.dumps(payload)

    def json(self) -> object:
        return self._payload


class FakeHttpClient:
    """Serves blocked_users rows and records every call."""

    def __init__(self) -> None:
        self.rows: list[dict[str, object]] = []
        self.status = 200
        self.calls: list[tuple[str, dict[str, object]]] = []
        self.closed = False

    def get(self, url: str, params: dict | None = None, headers: dict | None = None) -> FakeResponse:
        self.calls.append((url, dict(params or {})))
        if self.status >= 400:
            return FakeResponse(self.status, {"message": "boom"})
        return FakeResponse(200, [dict(row) for row in self.rows])

    def close(self) -> None:
        self.closed = True


class FakeSocket:
    """A websocket that replays a scripted list of frames then times out."""

    def __init__(self, frames: list[str], *, block: bool = False) -> None:
        self.frames = list(frames)
        self.sent: list[str] = []
        self.block = block
        self._closed = False

    def send(self, message: str) -> None:
        self.sent.append(message)

    def recv(self, timeout: float | None = None) -> str:
        if self.frames:
            return self.frames.pop(0)
        if self.block:
            time.sleep(timeout or 0.01)
            raise TimeoutError
        raise TimeoutError

    def close(self) -> None:
        self._closed = True

    def __enter__(self) -> FakeSocket:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()


def realtime_change(change: str, record: dict | None, old: dict | None = None) -> str:
    return json.dumps(
        {
            "event": "postgres_changes",
            "payload": {
                "data": {
                    "type": change,
                    "table": "blocked_users",
                    "record": record,
                    "old_record": old or {},
                }
            },
        }
    )


USERS_YAML = """
"10.0.0.10": analyst
"10.0.0.11":
  name: engineer-2
"10.0.0.12": intern
"""


@pytest.fixture()
def users_yaml(tmp_path: Path) -> Path:
    path = tmp_path / "users.yaml"
    path.write_text(USERS_YAML, encoding="utf-8")
    return path


# ---------------------------------------------------------------------------
# users.yaml fallback
# ---------------------------------------------------------------------------


def test_load_users_yaml_supports_both_shapes(tmp_path: Path) -> None:
    path = tmp_path / "users.yaml"
    path.write_text(USERS_YAML, encoding="utf-8")
    mapping = _load_users_yaml(path)
    assert mapping == {
        "10.0.0.10": "analyst",
        "10.0.0.11": "engineer-2",
        "10.0.0.12": "intern",
    }


def test_load_users_yaml_missing_or_broken_is_empty(tmp_path: Path) -> None:
    assert _load_users_yaml(tmp_path / "missing.yaml") == {}
    assert _load_users_yaml(None) == {}
    broken = tmp_path / "broken.yaml"
    broken.write_text("::: not yaml :::", encoding="utf-8")
    assert _load_users_yaml(broken) == {}


def test_user_for_falls_back_to_users_yaml(users_yaml: Path) -> None:
    bl = BlockList("", "", users_yaml)  # no url/key: offline mode
    assert bl.user_for("10.0.0.11") == "engineer-2"
    assert bl.user_for("192.0.2.9") is None


def test_user_for_prefers_block_row_user(users_yaml: Path) -> None:
    bl = BlockList("", "", users_yaml)
    bl.set_blocked("10.0.0.99", reason="excess bad credit", user="night-shift")
    info = bl.is_blocked("10.0.0.99")
    assert info == BlockInfo(ip="10.0.0.99", reason="excess bad credit", user="night-shift")
    assert bl.user_for("10.0.0.99") == "night-shift"


def test_users_yaml_reload_on_mtime_change(users_yaml: Path) -> None:
    bl = BlockList("", "", users_yaml)
    assert bl.user_for("10.0.0.12") == "intern"
    time.sleep(0.02)
    users_yaml.write_text('"10.0.0.12": contractor\n', encoding="utf-8")
    import os

    os.utime(users_yaml, (time.time() + 5, time.time() + 5))
    assert bl.reload_users()["10.0.0.12"] == "contractor"
    assert bl.user_for("10.0.0.12") == "contractor"


# ---------------------------------------------------------------------------
# Polling
# ---------------------------------------------------------------------------


def test_refresh_replaces_list_and_reports_count(users_yaml: Path) -> None:
    http = FakeHttpClient()
    http.rows = [
        {"ip": "10.0.0.10", "user": "analyst", "reason": "policy", "active": True},
        {"ip": "10.0.0.11", "user": None, "reason": "", "active": True},
    ]
    bl = BlockList("https://demo.supabase.co", "service", users_yaml, client=http, realtime=False)
    assert bl.refresh() == 2
    assert bl.blocked_count() == 2
    assert bl.is_blocked("10.0.0.10") == BlockInfo("10.0.0.10", "policy", "analyst")
    assert bl.is_blocked("10.0.0.11") == BlockInfo("10.0.0.11", "blocked by administrator", "engineer-2")
    assert bl.is_blocked("10.0.0.12") is None
    url, params = http.calls[0]
    assert url.endswith("/rest/v1/blocked_users")
    assert params["active"] == "eq.true"


def test_refresh_filters_inactive_rows(users_yaml: Path) -> None:
    http = FakeHttpClient()
    http.rows = [
        {"ip": "10.0.0.10", "active": True, "reason": "a"},
        {"ip": "10.0.0.11", "active": False, "reason": "b"},
    ]
    bl = BlockList("https://demo.supabase.co", "service", users_yaml, client=http, realtime=False)
    bl.refresh()
    assert bl.blocked_count() == 1
    assert bl.is_blocked("10.0.0.11") is None


def test_outage_keeps_last_known_list(users_yaml: Path) -> None:
    http = FakeHttpClient()
    http.rows = [{"ip": "10.0.0.10", "active": True, "reason": "policy"}]
    bl = BlockList(
        "https://demo.supabase.co",
        "service",
        users_yaml,
        client=http,
        realtime=False,
        poll_interval_s=0.05,
    )
    bl.start()
    try:
        assert bl.is_blocked("10.0.0.10") is not None
        http.status = 503
        with pytest.raises(RuntimeError):
            bl.refresh()
        assert bl.is_blocked("10.0.0.10") is not None, "outage must not clear the list"
        status = bl.status()
        assert status["last_poll_ok"] is False
        assert status["blocked"] == 1
    finally:
        bl.stop()


def test_network_error_keeps_last_known_list(users_yaml: Path) -> None:
    class ExplodingClient(FakeHttpClient):
        def get(self, url: str, params: dict | None = None, headers: dict | None = None):  # type: ignore[override]
            raise OSError("connection refused")

    bl = BlockList("https://demo.supabase.co", "service", users_yaml, client=ExplodingClient(), realtime=False)
    bl.set_blocked("10.0.0.10", "policy")
    with pytest.raises(OSError):
        bl.refresh()
    assert bl.is_blocked("10.0.0.10") is not None


def test_start_without_url_does_not_network(users_yaml: Path) -> None:
    bl = BlockList("", "", users_yaml).start()
    try:
        status = bl.status()
        assert status["url_configured"] is False
        assert status["last_poll_at"] is None
        assert bl.user_for("10.0.0.10") == "analyst"
    finally:
        bl.stop()


def test_start_tolerates_initial_refresh_failure(users_yaml: Path) -> None:
    http = FakeHttpClient()
    http.status = 500
    bl = BlockList(
        "https://demo.supabase.co",
        "service",
        users_yaml,
        client=http,
        realtime=False,
        poll_interval_s=0.05,
    ).start()
    try:
        assert bl.blocked_count() == 0
        assert bl.status()["last_poll_ok"] is False
    finally:
        bl.stop()


def test_poll_loop_picks_up_a_new_block_within_interval(users_yaml: Path) -> None:
    http = FakeHttpClient()
    bl = BlockList(
        "https://demo.supabase.co",
        "service",
        users_yaml,
        client=http,
        realtime=False,
        poll_interval_s=0.05,
    ).start()
    try:
        assert bl.is_blocked("10.0.0.10") is None
        http.rows = [{"ip": "10.0.0.10", "active": True, "reason": "admin block"}]
        deadline = time.monotonic() + 2.0
        while time.monotonic() < deadline and bl.is_blocked("10.0.0.10") is None:
            time.sleep(0.01)
        info = bl.is_blocked("10.0.0.10")
        assert info is not None
        assert info.reason == "admin block"
        assert info.user == "analyst"
    finally:
        bl.stop()


# ---------------------------------------------------------------------------
# Realtime frame handling
# ---------------------------------------------------------------------------


def test_realtime_message_parsing_applies_insert_update_delete(users_yaml: Path) -> None:
    bl = BlockList("", "", users_yaml)
    rt = RealtimeBlockList(
        "https://demo.supabase.co",
        "anon",
        on_insert=bl._on_realtime_change,
        on_update=bl._on_realtime_change,
        on_delete=bl._on_realtime_delete,
    )
    rt.handle_message(json.dumps({"event": "phx_reply", "payload": {"status": "ok"}}))
    assert rt.joined

    rt.handle_message(realtime_change("INSERT", {"ip": "10.0.0.10", "active": True, "reason": "rt insert"}))
    assert bl.is_blocked("10.0.0.10") == BlockInfo("10.0.0.10", "rt insert", "analyst")

    rt.handle_message(realtime_change("UPDATE", {"ip": "10.0.0.10", "active": False, "reason": "rt unblock"}))
    assert bl.is_blocked("10.0.0.10") is None

    rt.handle_message(realtime_change("INSERT", {"ip": "10.0.0.11", "active": True, "reason": "second"}))
    rt.handle_message(realtime_change("DELETE", None, {"ip": "10.0.0.11"}))
    assert bl.is_blocked("10.0.0.11") is None


def test_realtime_ignores_other_tables_and_garbage(users_yaml: Path) -> None:
    bl = BlockList("", "", users_yaml)
    rt = RealtimeBlockList(
        "https://demo.supabase.co",
        "anon",
        on_insert=bl._on_realtime_change,
        on_update=bl._on_realtime_change,
        on_delete=bl._on_realtime_delete,
    )
    rt.handle_message("not json")
    rt.handle_message(json.dumps({"event": "postgres_changes", "payload": {"data": {"table": "requests", "type": "INSERT", "record": {"ip": "x"}}}}))
    rt.handle_message(json.dumps({"event": "postgres_changes", "payload": {"data": {"table": "blocked_users", "type": "INSERT", "record": None}}}))
    assert bl.blocked_count() == 0


def test_realtime_join_rejected_is_recorded(users_yaml: Path) -> None:
    bl = BlockList("", "", users_yaml)
    rt = RealtimeBlockList(
        "https://demo.supabase.co",
        "anon",
        on_insert=bl._on_realtime_change,
        on_update=bl._on_realtime_change,
        on_delete=bl._on_realtime_delete,
    )
    rt.handle_message(json.dumps({"event": "phx_reply", "payload": {"status": "error", "response": {"reason": "unauthorized"}}}))
    assert not rt.joined
    assert "unauthorized" in rt.last_error


def test_realtime_run_with_fake_socket_blocks_then_unblocks(users_yaml: Path) -> None:
    bl = BlockList("", "", users_yaml)
    frames = [
        json.dumps({"event": "phx_reply", "payload": {"status": "ok"}}),
        realtime_change("INSERT", {"ip": "10.0.0.12", "active": True, "reason": "realtime"}),
    ]
    socket = FakeSocket(frames, block=True)
    stop = threading.Event()
    rt = RealtimeBlockList(
        "https://demo.supabase.co",
        "anon",
        on_insert=bl._on_realtime_change,
        on_update=bl._on_realtime_change,
        on_delete=bl._on_realtime_delete,
        connect=lambda *a, **k: socket,
        stop_event=stop,
        heartbeat_s=0.05,
    )
    thread = threading.Thread(target=rt.run, daemon=True)
    thread.start()
    try:
        deadline = time.monotonic() + 2.0
        while time.monotonic() < deadline and bl.is_blocked("10.0.0.12") is None:
            time.sleep(0.01)
        assert bl.is_blocked("10.0.0.12") is not None
        assert rt.joined
        assert socket.sent, "client must send a join message"
        assert any("phx_join" in message for message in socket.sent)
    finally:
        stop.set()
        thread.join(timeout=2.0)


def test_realtime_ws_url_derivation() -> None:
    from shared.blocklist_client import _ws_url

    assert _ws_url("https://demo.supabase.co", "k").startswith("wss://demo.supabase.co/realtime/v1/websocket")
    assert "apikey=k" in _ws_url("https://demo.supabase.co", "k")
    assert _ws_url("http://127.0.0.1:54321", "k").startswith("ws://127.0.0.1:54321")


def test_context_manager_stops_threads(users_yaml: Path) -> None:
    http = FakeHttpClient()
    bl = BlockList(
        "https://demo.supabase.co",
        "service",
        users_yaml,
        client=http,
        realtime=False,
        poll_interval_s=0.05,
    )
    with bl:
        assert bl.status()["blocked"] == 0
    # Injected clients are caller-owned, so the client stays open; the poll thread
    # must be gone.
    assert http.closed is False
    assert bl._threads == []


def test_status_snapshot_is_serialisable(users_yaml: Path) -> None:
    http = FakeHttpClient()
    http.rows = [{"ip": "10.0.0.10", "active": True, "reason": "x"}]
    bl = BlockList("https://demo.supabase.co", "svc", users_yaml, client=http, realtime=False)
    bl.refresh()
    json.dumps(bl.status())
    json.dumps({ip: info.to_dict() for ip, info in bl.snapshot().items()})
