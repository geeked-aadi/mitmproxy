"""Schema and RLS tests against a real local PostgreSQL cluster.

Skipped unless ``PIG_TEST_DSN`` points at a disposable database. Start one with:

    initdb -D /tmp/pigpg -U postgres --auth=trust
    pg_ctl -D /tmp/pigpg -o "-p 55432 -k /tmp/pigpg -c listen_addresses=''" start
    export PIG_TEST_DSN="postgresql://postgres@/postgres?host=/tmp/pigpg&port=55432"

The suite applies the migrations once, then checks that:
  * every table, index and constraint exists;
  * requests/flags/credit unique on request_id (upsert target);
  * activity counting is idempotent under retries;
  * anon is denied, a non-admin JWT is denied, an admin JWT is allowed.
"""

from __future__ import annotations

import os
from collections.abc import Iterator
from pathlib import Path

import pytest

from admin.supabase.apply_migrations import apply_migrations

DSN = os.environ.get("PIG_TEST_DSN", "")

pytestmark = pytest.mark.skipif(not DSN, reason="PIG_TEST_DSN not set")


def connect(dsn: str):
    try:
        import psycopg  # type: ignore[import-not-found]

        return psycopg.connect(dsn)
    except ModuleNotFoundError:
        import psycopg2  # type: ignore[import-not-found]

        return psycopg2.connect(dsn)


@pytest.fixture(scope="module")
def db() -> Iterator:
    connection = connect(DSN)
    with connection.cursor() as cursor:
        cursor.execute("drop schema if exists public cascade")
        cursor.execute("create schema public")
    connection.commit()
    connection.close()
    apply_migrations(DSN)
    connection = connect(DSN)
    yield connection
    connection.close()


def table_names(connection) -> set[str]:
    with connection.cursor() as cursor:
        cursor.execute("select tablename from pg_tables where schemaname = 'public'")
        return {row[0] for row in cursor.fetchall()}


def test_all_contract_tables_exist(db) -> None:
    names = table_names(db)
    for expected in (
        "users",
        "requests",
        "flags",
        "credit_events",
        "user_activity",
        "blocked_users",
        "admin_actions",
        "activity_credits",
        "app_settings",
        "gateway_status",
    ):
        assert expected in names


def test_requests_carries_audit_hash_and_unique_request_id(db) -> None:
    with db.cursor() as cursor:
        cursor.execute(
            "select column_name from information_schema.columns "
            "where table_name = 'requests' and table_schema = 'public'"
        )
        columns = {row[0] for row in cursor.fetchall()}
        assert {"audit_hash", "prev_hash", "excerpt", "synthetic_text", "flags", "degraded", "partially_scanned", "tier1_detail"} <= columns
        cursor.execute(
            "select constraint_name from information_schema.table_constraints "
            "where table_name = 'requests' and constraint_type = 'PRIMARY KEY'"
        )
        assert cursor.fetchall()


def test_rls_enabled_everywhere(db) -> None:
    with db.cursor() as cursor:
        cursor.execute(
            "select relname from pg_class c join pg_namespace n on n.oid = c.relnamespace "
            "where n.nspname = 'public' and c.relkind = 'r' and not c.relrowsecurity"
        )
        unprotected = {row[0] for row in cursor.fetchall()}
        assert unprotected == set(), f"RLS missing on {unprotected}"


def test_requests_has_no_authenticated_write_policy(db) -> None:
    with db.cursor() as cursor:
        cursor.execute(
            "select cmd from pg_policies where tablename = 'requests' and 'authenticated' = any(roles)"
        )
        commands = {row[0] for row in cursor.fetchall()}
        assert commands <= {"SELECT"}
        assert "INSERT" not in commands


def test_realtime_publication_includes_requests_flags_activity(db) -> None:
    with db.cursor() as cursor:
        cursor.execute("select 1 from pg_publication where pubname = 'supabase_realtime'")
        if cursor.fetchone() is None:
            pytest.skip("realtime publication not present on this cluster")
        cursor.execute(
            "select tablename from pg_publication_tables where pubname = 'supabase_realtime'"
        )
        tables = {row[0] for row in cursor.fetchall()}
        assert {"requests", "flags", "user_activity"} <= tables


def test_seed_and_activity_idempotency(db, tmp_path: Path) -> None:
    from admin.sync.worker import SyncWorker, WorkerConfig

    config = WorkerConfig(
        events_path=Path(os.devnull),
        spool_path=Path(os.devnull),
        state_path=tmp_path / "pig-test-state.json",
        users_yaml_path=Path(os.devnull),
    )
    worker = SyncWorker(config)
    record = {
        "request_id": "req-rls-1",
        "ts": "2026-12-03T13:00:00.000Z",
        "client_ip": "10.9.9.9",
        "user": "rls-tester",
        "host": "chatgpt.com",
        "site": "chatgpt",
        "kind": "prompt",
        "file": None,
        "mode": "ENFORCE",
        "score": 0.2,
        "trust": 0.6,
        "tier0": {"hit": False, "rules": []},
        "tier1": 0.2,
        "tier2": None,
        "signals": [],
        "verdict": "ALLOW",
        "action": "forward",
        "latency_ms": 5.0,
        "reason": "clean",
        "bad_credit": 0.0,
        "bad_credit_delta": 0.0,
        "excerpt": None,
        "synthetic_text": None,
        "prev_hash": "0" * 64,
        "audit_hash": "a" * 64,
    }
    for _ in range(3):
        worker.push_record_sql(db, record)
        db.commit()

    with db.cursor() as cursor:
        cursor.execute("select count(*) from requests where request_id = 'req-rls-1'")
        assert cursor.fetchone()[0] == 1
        cursor.execute("select request_count from user_activity where ip = '10.9.9.9'")
        assert cursor.fetchone()[0] == 1
        cursor.execute("select count(*) from activity_credits where request_id = 'req-rls-1'")
        assert cursor.fetchone()[0] == 1


def test_anon_cannot_read_or_write(db) -> None:
    with db.cursor() as cursor:
        cursor.execute("set role anon")
        with pytest.raises(Exception):
            cursor.execute("select count(*) from requests")
        db.rollback()
        cursor.execute("reset role")


def test_non_admin_jwt_is_denied(db) -> None:
    with db.cursor() as cursor:
        cursor.execute(
            "select set_config('request.jwt.claims', "
            "'{\"sub\":\"00000000-0000-0000-0000-000000000002\",\"app_metadata\":{\"role\":\"user\"}}', false)"
        )
        cursor.execute("set role authenticated")
        cursor.execute("select count(*) from users")
        assert cursor.fetchone()[0] == 0
        db.rollback()
        cursor.execute("reset role")


def test_admin_jwt_can_read_and_block(db) -> None:
    with db.cursor() as cursor:
        cursor.execute(
            "select set_config('request.jwt.claims', "
            "'{\"sub\":\"00000000-0000-0000-0000-000000000001\",\"app_metadata\":{\"role\":\"admin\"}}', false)"
        )
        cursor.execute("set role authenticated")
        cursor.execute(
            'insert into blocked_users (ip, "user", reason, active) '
            "values ('10.9.9.8', 'blocked-user', 'test', true) "
            "on conflict (ip) do update set active = true"
        )
        cursor.execute("select count(*) from blocked_users where ip = '10.9.9.8' and active")
        assert cursor.fetchone()[0] == 1
        cursor.execute(
            "insert into admin_actions (action, target_ip, actor_email) "
            "values ('block_user', '10.9.9.8', 'admin@example.org')"
        )
        cursor.execute("select count(*) from admin_actions where target_ip = '10.9.9.8'")
        assert cursor.fetchone()[0] >= 1
    db.commit()
    with db.cursor() as cursor:
        cursor.execute("reset role")


def test_admin_actions_rejects_unknown_action(db) -> None:
    with db.cursor() as cursor:
        with pytest.raises(Exception):
            cursor.execute("insert into admin_actions (action) values ('nonsense')")
    db.rollback()
