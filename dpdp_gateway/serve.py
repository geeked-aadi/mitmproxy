"""Uvicorn launcher for DPDP Privacy Layer Gateway (127.0.0.1:8788)."""

from __future__ import annotations

import logging
import os
import sys
from pathlib import Path

import uvicorn

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from shared.env import load_env  # noqa: E402


def main() -> int:
    load_env()
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)-7s %(name)s %(message)s",
    )
    host = os.getenv("DPDP_GATEWAY_HOST", "127.0.0.1")
    port = int(os.getenv("DPDP_GATEWAY_PORT", "8788"))
    uvicorn.run("dpdp_gateway.app:app", host=host, port=port, log_level="info")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
