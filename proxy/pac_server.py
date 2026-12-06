"""Hardened static HTTP server for proxy.pac and the public CA certificate."""

from __future__ import annotations

import argparse
import logging
from functools import partial
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import unquote, urlparse

from proxy.config import ProxyConfig
from proxy.runner import validate_listen_host

logger = logging.getLogger("proxy.pac_server")

_ALLOWED_EXTENSIONS: dict[str, str] = {
    ".pac": "application/x-ns-proxy-autoconfig",
    ".pem": "application/x-x509-ca-cert",
    ".crt": "application/x-x509-ca-cert",
    ".cer": "application/x-x509-ca-cert",
}

_FORBIDDEN_FILENAMES = frozenset(
    {
        "mitmproxy-ca.pem",
        "mitmproxy-ca-key.pem",
        "mitmproxy-dhparam.pem",
    }
)


def resolve_public_file(public_dir: Path, url_path: str) -> tuple[Path | None, str]:
    """Validate and resolve a safe single-segment public file inside public_dir.

    Returns ``(resolved_path, content_type)`` or ``(None, "")`` when rejected.
    Explicitly refuses directory listings, path traversal, symlinks escaping
    ``public_dir``, private key filenames, or files containing PRIVATE KEY data.
    """
    parsed_path = unquote(urlparse(url_path).path)
    if not parsed_path.startswith("/") or parsed_path == "/":
        return None, ""

    rel = parsed_path.lstrip("/")
    if not rel or "/" in rel or "\\" in rel or ".." in rel or "\x00" in rel:
        return None, ""

    low = rel.lower()
    if low in _FORBIDDEN_FILENAMES or "key" in low:
        return None, ""

    root = public_dir.resolve()
    candidate = (root / rel).resolve()
    try:
        candidate.relative_to(root)
    except ValueError:
        return None, ""

    if not candidate.is_file():
        return None, ""

    ext = candidate.suffix.lower()
    mime = _ALLOWED_EXTENSIONS.get(ext)
    if mime is None:
        return None, ""

    if ext in (".pem", ".crt", ".cer"):
        try:
            text = candidate.read_text(encoding="utf-8", errors="replace")
        except OSError:
            return None, ""
        if "PRIVATE KEY" in text or "BEGIN CERTIFICATE" not in text:
            return None, ""

    return candidate, mime


class PacStaticHandler(BaseHTTPRequestHandler):
    """HTTP request handler serving only validated public/ files."""

    server_version = "llmgw-pac/1.0"

    def __init__(self, *args, public_dir: Path, **kwargs) -> None:
        self.public_dir = Path(public_dir)
        super().__init__(*args, **kwargs)

    def log_message(self, format: str, *args) -> None:
        # Log only path/status without client headers or bodies.
        logger.info("%s - %s", self.client_address[0], format % args)

    def _handle_read(self, *, send_body: bool) -> None:
        file_path, content_type = resolve_public_file(self.public_dir, self.path)
        if file_path is None:
            body = b"Not Found\n"
            self.send_response(HTTPStatus.NOT_FOUND)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            if send_body:
                self.wfile.write(body)
            return

        data = file_path.read_bytes()
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "public, max-age=300")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        if send_body:
            self.wfile.write(data)

    def do_GET(self) -> None:  # noqa: N802
        self._handle_read(send_body=True)

    def do_HEAD(self) -> None:  # noqa: N802
        self._handle_read(send_body=False)

    def _method_not_allowed(self) -> None:
        body = b"Method Not Allowed\n"
        self.send_response(HTTPStatus.METHOD_NOT_ALLOWED)
        self.send_header("Allow", "GET, HEAD")
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self) -> None:  # noqa: N802
        self._method_not_allowed()

    def do_PUT(self) -> None:  # noqa: N802
        self._method_not_allowed()

    def do_DELETE(self) -> None:  # noqa: N802
        self._method_not_allowed()


def create_pac_server(
    host: str,
    port: int,
    public_dir: Path,
    *,
    allow_wildcard: bool = False,
) -> ThreadingHTTPServer:
    """Create a ThreadingHTTPServer bound to host:port serving only public_dir."""
    bind_host = validate_listen_host(host, allow_wildcard=allow_wildcard)
    resolved_dir = Path(public_dir)
    resolved_dir.mkdir(parents=True, exist_ok=True)
    handler = partial(PacStaticHandler, public_dir=resolved_dir)
    ThreadingHTTPServer.allow_reuse_address = True
    return ThreadingHTTPServer((bind_host, int(port)), handler)


def main(argv: list[str] | None = None) -> int:
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )
    parser = argparse.ArgumentParser(description="Serve proxy.pac and public CA cert from public/.")
    parser.add_argument("--host", default=None, help="LAN IP to bind to (defaults to config.pac_host).")
    parser.add_argument("--port", type=int, default=None, help="TCP port to bind to (defaults to config.pac_port).")
    parser.add_argument("--public-dir", type=Path, default=None, help="public/ folder path.")
    parser.add_argument("--allow-wildcard", action="store_true", help="Allow 0.0.0.0 bind (non-prod only).")
    args = parser.parse_args(argv)

    cfg = ProxyConfig.from_env()
    host = args.host or cfg.pac_host
    port = int(args.port or cfg.pac_port)
    pub_dir = args.public_dir or cfg.public_dir

    server = create_pac_server(host, port, pub_dir, allow_wildcard=args.allow_wildcard)
    logger.info("Serving PAC & public CA cert from %s on http://%s:%d/", pub_dir, host, port)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
