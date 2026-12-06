"""Fake supervisor script for Phase 2 panel testing: walks apply_status through pending -> applied/failed."""

from __future__ import annotations

import argparse
import time


def main() -> None:
    parser = argparse.ArgumentParser(description="Fake supervisor status walker")
    parser.add_argument("--outcome", choices=("applied", "failed", "rolled_back"), default="applied")
    parser.add_argument("--delay", type=float, default=1.0)
    args = parser.parse_args()

    print("server_settings.apply_status -> pending", flush=True)
    time.sleep(args.delay)
    print(f"server_settings.apply_status -> {args.outcome}", flush=True)


if __name__ == "__main__":
    main()
