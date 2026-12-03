"""Load key/value credentials from the repo ``.env``.

Every Python entry point that needs Supabase calls :func:`load_env` once. It is
deliberately tiny and dependency-free: the repo's ``.env`` is gitignored, and the
shell may already have exported the values, which always win.

Precedence: existing process environment > ``.env`` in the repo root > defaults.
Supported syntax: ``KEY=value``, optional single/double quotes, ``#`` comments,
blank lines, and a leading ``export ``.
"""

from __future__ import annotations

import os
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_ENV_FILE = REPO_ROOT / ".env"


def parse_env_file(path: Path) -> dict[str, str]:
    """Parse a dotenv file into a mapping. Never raises on malformed lines."""
    values: dict[str, str] = {}
    if not path.is_file():
        return values
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("export "):
            line = line[len("export ") :].strip()
        if "=" not in line:
            continue
        key, _, value = line.partition("=")
        key = key.strip()
        value = value.strip()
        if not key:
            continue
        if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
            value = value[1:-1]
        else:
            # Strip a trailing inline comment only when unquoted.
            marker = value.find(" #")
            if marker != -1:
                value = value[:marker].rstrip()
        values[key] = value
    return values


def load_env(path: Path | None = None, *, override: bool = False) -> dict[str, str]:
    """Load the repo ``.env`` into ``os.environ`` and return what was loaded."""
    env_path = path or DEFAULT_ENV_FILE
    values = parse_env_file(env_path)
    for key, value in values.items():
        if override or key not in os.environ:
            os.environ[key] = value
    return values
