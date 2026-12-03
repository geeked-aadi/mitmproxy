"""Tests for the tiny dotenv loader."""

from __future__ import annotations

import os
from pathlib import Path

from shared.env import load_env, parse_env_file


def test_parse_env_file_basic(tmp_path: Path) -> None:
    path = tmp_path / ".env"
    path.write_text(
        "\n".join(
            [
                "# comment",
                "SUPABASE_URL=https://demo.supabase.co",
                "export SUPABASE_SERVICE_KEY=abc123",
                'QUOTED="value with spaces"',
                "SINGLE='another value'",
                "INLINE=value # trailing comment",
                "",
                "MALFORMED_LINE",
                "EMPTY=",
            ]
        ),
        encoding="utf-8",
    )
    values = parse_env_file(path)
    assert values["SUPABASE_URL"] == "https://demo.supabase.co"
    assert values["SUPABASE_SERVICE_KEY"] == "abc123"
    assert values["QUOTED"] == "value with spaces"
    assert values["SINGLE"] == "another value"
    assert values["INLINE"] == "value"
    assert values["EMPTY"] == ""
    assert "MALFORMED_LINE" not in values


def test_parse_env_file_missing_returns_empty(tmp_path: Path) -> None:
    assert parse_env_file(tmp_path / "missing") == {}


def test_load_env_does_not_override_existing(tmp_path: Path, monkeypatch) -> None:
    path = tmp_path / ".env"
    path.write_text("PIG_TEST_KEY=from-file\n", encoding="utf-8")
    monkeypatch.setenv("PIG_TEST_KEY", "from-env")
    load_env(path)
    assert os.environ["PIG_TEST_KEY"] == "from-env"

    monkeypatch.delenv("PIG_TEST_KEY")
    load_env(path)
    assert os.environ["PIG_TEST_KEY"] == "from-file"

    load_env(path, override=True)
    assert os.environ["PIG_TEST_KEY"] == "from-file"


def test_repo_env_is_gitignored() -> None:
    repo = Path(__file__).resolve().parents[2]
    ignore = (repo / ".gitignore").read_text(encoding="utf-8").splitlines()
    assert ".env" in ignore
