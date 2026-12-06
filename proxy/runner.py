"""Windows/Server Edition launcher for mitmdump with gateway /ready gating and strict allow_hosts."""

from __future__ import annotations

import argparse
import logging
import sys
import time
from pathlib import Path

import httpx

from proxy.config import ProxyConfig

logger = logging.getLogger("proxy.runner")

_PROXY_DIR = Path(__file__).resolve().parent
_DEFAULT_ADDON_PATH = _PROXY_DIR / "addon.py"


def validate_listen_host(listen_host: str, *, allow_wildcard: bool = False) -> str:
    """Ensure the proxy binds to an explicit LAN/loopback IP rather than 0.0.0.0."""
    clean = (listen_host or "").strip()
    if not clean:
        raise ValueError("Proxy listen_host must not be empty")
    if not allow_wildcard and clean in ("0.0.0.0", "::", "*"):
        raise ValueError(
            f"Refusing wildcard listen_host={clean!r}; configure the server LAN IP in gateway.yaml or PROXY_LISTEN_HOST"
        )
    return clean


def wait_for_gateway_ready(
    gateway_url: str,
    *,
    token: str = "",
    timeout_s: float = 120.0,
    poll_interval_s: float = 1.0,
    allow_health_fallback: bool = True,
    transport: httpx.BaseTransport | None = None,
) -> bool:
    """Poll GET /ready until the gateway reports ready=True or timeout expires."""
    base = gateway_url.rstrip("/")
    headers = {"X-Gateway-Token": token} if token else {}
    deadline = time.monotonic() + max(0.1, timeout_s)
    warned_404 = False

    with httpx.Client(base_url=base, headers=headers, timeout=5.0, transport=transport) as client:
        while True:
            try:
                resp = client.get("/ready")
                if resp.status_code == 200:
                    data = resp.json()
                    if isinstance(data, dict) and data.get("ready") is True:
                        logger.info("Gateway /ready confirmed ready")
                        return True
                elif resp.status_code == 404 and allow_health_fallback:
                    if not warned_404:
                        logger.warning("Gateway /ready returned 404; falling back to GET /health")
                        warned_404 = True
                    h_resp = client.get("/health")
                    if h_resp.status_code == 200:
                        return True
            except (httpx.HTTPError, ValueError):
                pass

            if time.monotonic() >= deadline:
                return False
            time.sleep(max(0.05, poll_interval_s))


def build_mitmdump_args(
    config: ProxyConfig,
    *,
    addon_path: Path = _DEFAULT_ADDON_PATH,
    allow_wildcard: bool = False,
) -> list[str]:
    """Build mitmdump CLI arguments from ProxyConfig."""
    listen_host = validate_listen_host(config.listen_host, allow_wildcard=allow_wildcard)
    args: list[str] = [
        "--mode",
        f"regular@{listen_host}:{config.listen_port}",
    ]
    if config.wireguard_enabled:
        args.extend(
            [
                "--mode",
                f"wireguard:{config.wireguard_conf}@{listen_host}:{config.wireguard_port}",
                "--set",
                "http3=false",
            ]
        )

    args.extend(
        [
            "--set",
            f"confdir={config.confdir}",
            "--set",
            f"flow_detail={config.flow_detail}",
        ]
    )

    for pattern in config.allow_hosts_regexes():
        args.extend(["--allow-hosts", pattern])

    args.extend(["-s", str(addon_path)])
    return args


def main(argv: list[str] | None = None) -> int:
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )
    parser = argparse.ArgumentParser(description="Run Prompt Injection Gateway mitmdump proxy.")
    parser.add_argument("--allow-wildcard", action="store_true", help="Allow 0.0.0.0 bind (non-prod only).")
    parser.add_argument("--skip-ready-wait", action="store_true", help="Do not poll /ready before starting mitmdump.")
    parser.add_argument("--strict-ready", action="store_true", help="Fail if /ready returns 404 instead of falling back to /health.")
    parser.add_argument("--dry-run", action="store_true", help="Print resolved mitmdump arguments and exit.")
    args = parser.parse_args(argv)

    cfg = ProxyConfig.from_env()
    mitm_args = build_mitmdump_args(cfg, allow_wildcard=args.allow_wildcard)

    if args.dry_run:
        print("mitmdump " + " ".join(mitm_args))
        return 0

    cfg.confdir.mkdir(parents=True, exist_ok=True)

    if not args.skip_ready_wait:
        logger.info("Waiting for gateway readiness at %s/ready (timeout=%.0fs)...", cfg.gateway_url, cfg.ready_timeout_s)
        ready = wait_for_gateway_ready(
            cfg.gateway_url,
            token=cfg.gateway_token,
            timeout_s=cfg.ready_timeout_s,
            poll_interval_s=cfg.ready_poll_interval_s,
            allow_health_fallback=not args.strict_ready,
        )
        if not ready:
            logger.error("Gateway did not become ready within %.0fs", cfg.ready_timeout_s)
            return 1

    from mitmproxy.tools.main import mitmdump

    logger.info("Starting mitmdump on %s:%d (flow_detail=%d, wireguard=%s)", cfg.listen_host, cfg.listen_port, cfg.flow_detail, cfg.wireguard_enabled)
    result = mitmdump(mitm_args)
    return int(result) if isinstance(result, int) else 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
