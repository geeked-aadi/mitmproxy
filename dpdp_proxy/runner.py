"""Combined mitmdump launcher loading DPDP pre/post addons around untouched proxy/addon.py."""

from __future__ import annotations

import argparse
import logging
import os
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from proxy.config import ProxyConfig  # noqa: E402
from proxy.runner import build_mitmdump_args, wait_for_gateway_ready  # noqa: E402

logger = logging.getLogger("dpdp_proxy.runner")

_DPDP_PRE = Path(__file__).resolve().parent / "pre_addon.py"
_PI_ADDON = REPO_ROOT / "proxy" / "addon.py"
_DPDP_POST = Path(__file__).resolve().parent / "post_addon.py"


def build_combined_mitmdump_args(config: ProxyConfig, *, allow_wildcard: bool = False) -> list[str]:
    base_args = build_mitmdump_args(config, addon_path=_PI_ADDON, allow_wildcard=allow_wildcard)
    # Replace trailing ["-s", str(_PI_ADDON)] with pre -> pi -> post chain
    if len(base_args) >= 2 and base_args[-2] == "-s":
        base_args = base_args[:-2]
    base_args.extend(["-s", str(_DPDP_PRE), "-s", str(_PI_ADDON), "-s", str(_DPDP_POST)])
    return base_args


def main(argv: list[str] | None = None) -> int:
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )
    parser = argparse.ArgumentParser(description="Run mitmdump with DPDP + Prompt Injection addons.")
    parser.add_argument("--allow-wildcard", action="store_true")
    parser.add_argument("--skip-ready-wait", action="store_true")
    args = parser.parse_args(argv)

    cfg = ProxyConfig.from_env()
    dpdp_url = os.getenv("DPDP_GATEWAY_URL", "http://127.0.0.1:8788").rstrip("/")
    cfg.confdir.mkdir(parents=True, exist_ok=True)

    if not args.skip_ready_wait:
        logger.info("Waiting for Prompt Injection Gateway at %s/ready...", cfg.gateway_url)
        if not wait_for_gateway_ready(
            cfg.gateway_url,
            token=cfg.gateway_token,
            timeout_s=cfg.ready_timeout_s,
            poll_interval_s=cfg.ready_poll_interval_s,
        ):
            logger.error("Prompt Injection Gateway did not become ready")
            return 1

        logger.info("Waiting for DPDP Layer Gateway at %s/ready...", dpdp_url)
        if not wait_for_gateway_ready(
            dpdp_url,
            token=os.getenv("DPDP_GATEWAY_TOKEN") or cfg.gateway_token,
            timeout_s=cfg.ready_timeout_s,
            poll_interval_s=cfg.ready_poll_interval_s,
        ):
            logger.warning("DPDP Gateway not ready within timeout; starting proxy anyway")

    from mitmproxy.tools.main import mitmdump

    mitm_args = build_combined_mitmdump_args(cfg, allow_wildcard=args.allow_wildcard)
    logger.info("Starting combined DPDP + Prompt Injection mitmdump on %s:%d", cfg.listen_host, cfg.listen_port)
    result = mitmdump(mitm_args)
    return int(result) if isinstance(result, int) else 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
