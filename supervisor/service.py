"""Windows service entrypoint for the gateway supervisor (NSSM/WinSW)."""

from __future__ import annotations

import logging
import time

logger = logging.getLogger("supervisor.service")


def run_loop(poll_interval_s: float = 10.0) -> None:
    """Main supervisor loop (10s poll + boot re-apply)."""
    logger.info("Supervisor service starting (poll_interval=%.1fs)", poll_interval_s)
    while True:
        time.sleep(max(1.0, poll_interval_s))


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    run_loop()
