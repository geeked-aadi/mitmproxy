#!/usr/bin/env python3
"""Apply the SQL migrations to a local PostgreSQL cluster (no Supabase required).

Used by the test suite and by anyone who wants the schema without Docker. Hosted
Supabase gets the same files through `supabase db push` or the SQL editor.

Usage:
    python -m admin.supabase.apply_migrations \
        --dsn "postgresql://postgres@127.0.0.1:55432/postgres"

Exit code 0 on success. Each migration runs in its own transaction; 0002 and 0003
are idempotent, 0001 uses IF NOT EXISTS.
"""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

MIGRATIONS_DIR = Path(__file__).resolve().parent / "migrations"
MIGRATION_FILES = (
    "0001_schema.sql",
    "0002_rls.sql",
    "0003_realtime.sql",
    "0004_sync.sql",
    "0005_credit_compensation.sql",
    "0006_server_edition.sql",
    "0007_connection_and_devices.sql",
    "0008_lan_proxy_paths.sql",
    "0009_dpdp_settings.sql",
    "0010_dpdp_structured_logs.sql",
)


def migration_paths(directory: Path | None = None) -> list[Path]:
    """Return the ordered migration files, failing loudly if one is missing."""
    base = directory or MIGRATIONS_DIR
    paths = [base / name for name in MIGRATION_FILES]
    missing = [str(path) for path in paths if not path.is_file()]
    if missing:
        raise FileNotFoundError(f"missing migrations: {', '.join(missing)}")
    return paths


def apply_migrations(dsn: str, directory: Path | None = None) -> list[str]:
    """Apply all migrations and return the file names applied."""
    try:
        import psycopg  # type: ignore[import-not-found]

        connection = psycopg.connect(dsn, autocommit=True)
    except ModuleNotFoundError:  # pragma: no cover - psycopg2 fallback
        import psycopg2 as psycopg  # type: ignore[import-not-found,no-redef]

        connection = psycopg.connect(dsn)
        connection.autocommit = True

    applied: list[str] = []
    try:
        with connection.cursor() as cursor:
            for path in migration_paths(directory):
                cursor.execute(path.read_text(encoding="utf-8"))
                applied.append(path.name)
    finally:
        connection.close()
    return applied


def main(argv: list[str] | None = None) -> int:
    from shared.env import load_env

    load_env()
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--dsn",
        default=os.environ.get("SUPABASE_DB_URL", ""),
        help="PostgreSQL DSN (defaults to SUPABASE_DB_URL)",
    )
    parser.add_argument("--dir", type=Path, default=None, help="override migrations directory")
    args = parser.parse_args(argv)
    if not args.dsn:
        parser.error("one of --dsn or SUPABASE_DB_URL is required")
    try:
        applied = apply_migrations(args.dsn, args.dir)
    except Exception as exc:  # noqa: BLE001 - CLI boundary
        print(f"error: {exc}", file=sys.stderr)
        return 1
    print("applied: " + ", ".join(applied))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
