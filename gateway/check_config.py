"""Validate ``gateway.yaml`` without starting the service.

Usage:
    python -m gateway.check_config [path]

Exit codes: 0 valid, 2 invalid/missing (message printed to stderr). Importable for
tests via :func:`check`.
"""

from __future__ import annotations

import sys
from pathlib import Path

from gateway.config import ConfigError, config_summary, load_config


def check(path: str | Path | None = None, *, required: bool = True) -> tuple[bool, str]:
    """Return ``(ok, message)``. Never raises for a config problem."""
    try:
        cfg = load_config(path, required=required)
    except ConfigError as exc:
        return False, str(exc)
    summary = config_summary(cfg)
    lines = [f"config: {summary['config_path'] or '(built-in defaults)'}"]
    inf = summary["inference"]
    lines.append(f"inference: providers={inf['providers']} fp16={inf['fp16']} max_batch={inf['max_batch']}")
    lines.append(f"inference: model_dir={inf['model_dir']}")
    audit = summary["audit"]
    lines.append(f"audit: events={audit['events_path']} fsync={audit['fsync']}")
    lines.append(f"heartbeat: enabled={summary['heartbeat']['enabled']} interval_s={summary['heartbeat']['interval_s']}")
    lines.append(f"token: {'set' if summary['token_configured'] else 'NOT SET (auth disabled)'}")
    return True, "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    path = args[0] if args else None
    ok, message = check(path, required=True)
    stream = sys.stdout if ok else sys.stderr
    print(message, file=stream)
    return 0 if ok else 2


if __name__ == "__main__":
    raise SystemExit(main())
