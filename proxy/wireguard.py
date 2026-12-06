"""WireGuard peer configuration generator and peer-IP-to-user mapping for mitmproxy WireGuard mode."""

from __future__ import annotations

import argparse
import ipaddress
import json
import logging
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

logger = logging.getLogger("proxy.wireguard")


@dataclass(slots=True, frozen=True)
class WireGuardPeer:
    """Single WireGuard client peer definition."""

    name: str
    tunnel_ip: str
    private_key: str
    public_key: str


class PeerUserMap:
    """Thread-safe, mtime-reloading tunnel-IP-to-user mapping for WireGuard peers."""

    def __init__(self, path: str | Path | None = None) -> None:
        self.path = Path(path) if path else None
        self._lock = threading.RLock()
        self._mtime: float | None = None
        self._ip_to_user: dict[str, str] = {}

    def _current_mtime(self) -> float | None:
        if self.path is None or not self.path.is_file():
            return None
        try:
            return self.path.stat().st_mtime
        except OSError:
            return None

    def reload(self) -> dict[str, str]:
        """Reload peer IP -> user mapping if the YAML file changed."""
        if self.path is None or not self.path.is_file():
            with self._lock:
                self._ip_to_user = {}
                self._mtime = None
                return {}
        mtime = self._current_mtime()
        with self._lock:
            if mtime is not None and mtime == self._mtime:
                return dict(self._ip_to_user)
            try:
                raw: Any = yaml.safe_load(self.path.read_text(encoding="utf-8")) or {}
            except Exception as exc:
                logger.warning("Failed to parse WireGuard peers YAML %s: %s", self.path, exc)
                return dict(self._ip_to_user)

            mapping: dict[str, str] = {}
            source = raw.get("peers", raw) if isinstance(raw, dict) else {}
            if isinstance(source, dict):
                for key, val in source.items():
                    ip_clean = str(key).split("/", 1)[0].strip()
                    if isinstance(val, str) and val.strip():
                        mapping[ip_clean] = val.strip()
                    elif isinstance(val, dict):
                        user = val.get("user") or val.get("name")
                        if isinstance(user, str) and user.strip():
                            mapping[ip_clean] = user.strip()
            self._ip_to_user = mapping
            self._mtime = mtime
            return dict(self._ip_to_user)

    def user_for(self, ip: str) -> str | None:
        """Return the mapped username for a WireGuard peer tunnel IP, or None."""
        clean_ip = ip.split("/", 1)[0].strip()
        self.reload()
        with self._lock:
            return self._ip_to_user.get(clean_ip)

    def snapshot(self) -> dict[str, str]:
        """Return a copy of the current IP -> user map."""
        self.reload()
        with self._lock:
            return dict(self._ip_to_user)


def _gen_keypair() -> tuple[str, str]:
    """Generate a WireGuard X25519 (private_key, public_key) pair using mitmproxy_rs."""
    import mitmproxy_rs.wireguard as wg  # type: ignore[import-not-found]

    priv = str(wg.genkey())
    pub = str(wg.pubkey(priv))
    return priv, pub


def _pubkey_from_priv(private_key: str) -> str:
    import mitmproxy_rs.wireguard as wg  # type: ignore[import-not-found]

    return str(wg.pubkey(private_key))


def render_peer_conf(
    *,
    peer_private_key: str,
    peer_ip: str,
    server_public_key: str,
    endpoint_host: str,
    endpoint_port: int = 51820,
    dns_ip: str = "10.0.0.53",
    allowed_ips: str = "0.0.0.0/0",
) -> str:
    """Render a standard WireGuard client .conf profile."""
    return "\n".join(
        [
            "[Interface]",
            f"PrivateKey = {peer_private_key}",
            f"Address = {peer_ip}/32",
            f"DNS = {dns_ip}",
            "",
            "[Peer]",
            f"PublicKey = {server_public_key}",
            f"AllowedIPs = {allowed_ips}",
            f"Endpoint = {endpoint_host}:{endpoint_port}",
            "PersistentKeepalive = 25",
            "",
        ]
    )


def generate_wireguard_configs(
    *,
    endpoint_host: str,
    endpoint_port: int = 51820,
    peer_names: list[str],
    server_conf_path: Path,
    client_out_dir: Path,
    peers_yaml_path: Path,
    users_yaml_path: Path | None = None,
    subnet_base: str = "10.0.0.0/24",
    start_host_offset: int = 1,
) -> dict[str, Any]:
    """Generate mitmproxy wireguard.conf, client .conf profiles, and IP->user mapping YAML.

    Note: mitmproxy's built-in WireGuardServerInstance reads one ``client_key`` from
    ``wireguard.conf``. The first peer's key is written as ``client_key`` in
    ``wireguard.conf`` for stock mitmdump compatibility, and all peer definitions
    are saved alongside in ``wireguard_peers.yaml`` (and optionally ``users.yaml``).
    """
    if not peer_names:
        raise ValueError("At least one peer name is required")

    net = ipaddress.IPv4Network(subnet_base, strict=False)
    hosts = list(net.hosts())
    if start_host_offset < 1 or start_host_offset - 1 + len(peer_names) > len(hosts):
        raise ValueError(f"Not enough host addresses in {subnet_base} for {len(peer_names)} peers")

    server_conf_path.parent.mkdir(parents=True, exist_ok=True)
    client_out_dir.mkdir(parents=True, exist_ok=True)
    peers_yaml_path.parent.mkdir(parents=True, exist_ok=True)

    existing_server_key = ""
    if server_conf_path.is_file():
        try:
            loaded = json.loads(server_conf_path.read_text(encoding="utf-8"))
            if isinstance(loaded, dict) and isinstance(loaded.get("server_key"), str):
                existing_server_key = loaded["server_key"]
        except Exception:
            existing_server_key = ""

    if existing_server_key:
        server_priv = existing_server_key
        server_pub = _pubkey_from_priv(server_priv)
    else:
        server_priv, server_pub = _gen_keypair()

    peers: list[WireGuardPeer] = []
    peers_yaml_data: dict[str, dict[str, str]] = {}
    generated_files: list[Path] = []

    for idx, raw_name in enumerate(peer_names):
        clean_name = "".join(ch if ch.isalnum() or ch in ("-", "_") else "-" for ch in raw_name.strip())
        if not clean_name:
            clean_name = f"peer-{idx + 1}"
        # Reserve 10.0.0.53 for mitmproxy's built-in DNS listener in WireGuard mode
        host_idx = (start_host_offset - 1) + idx
        candidate_ip = str(hosts[host_idx])
        if candidate_ip == "10.0.0.53":
            host_idx += 1
            candidate_ip = str(hosts[host_idx])

        priv, pub = _gen_keypair()
        peer = WireGuardPeer(
            name=clean_name,
            tunnel_ip=candidate_ip,
            private_key=priv,
            public_key=pub,
        )
        peers.append(peer)
        peers_yaml_data[candidate_ip] = {
            "user": clean_name,
            "public_key": pub,
        }

        conf_text = render_peer_conf(
            peer_private_key=priv,
            peer_ip=candidate_ip,
            server_public_key=server_pub,
            endpoint_host=endpoint_host,
            endpoint_port=endpoint_port,
        )
        peer_file = client_out_dir / f"{clean_name}.conf"
        peer_file.write_text(conf_text, encoding="utf-8", newline="\n")
        generated_files.append(peer_file)

    server_payload = {
        "server_key": server_priv,
        "client_key": peers[0].private_key,
        "peers": [
            {"name": p.name, "tunnel_ip": p.tunnel_ip, "public_key": p.public_key}
            for p in peers
        ],
    }
    server_conf_path.write_text(
        json.dumps(server_payload, indent=2) + "\n",
        encoding="utf-8",
        newline="\n",
    )

    peers_yaml_path.write_text(
        yaml.safe_dump({"peers": peers_yaml_data}, sort_keys=True),
        encoding="utf-8",
        newline="\n",
    )

    if users_yaml_path is not None:
        existing_users: dict[str, Any] = {}
        if users_yaml_path.is_file():
            loaded_users = yaml.safe_load(users_yaml_path.read_text(encoding="utf-8"))
            if isinstance(loaded_users, dict):
                existing_users = dict(loaded_users)
        for p in peers:
            existing_users[p.tunnel_ip] = p.name
        users_yaml_path.parent.mkdir(parents=True, exist_ok=True)
        users_yaml_path.write_text(
            yaml.safe_dump(existing_users, sort_keys=False),
            encoding="utf-8",
            newline="\n",
        )

    return {
        "server_conf": str(server_conf_path),
        "server_public_key": server_pub,
        "peers_yaml": str(peers_yaml_path),
        "client_files": [str(f) for f in generated_files],
        "peers": [
            {"name": p.name, "tunnel_ip": p.tunnel_ip, "public_key": p.public_key}
            for p in peers
        ],
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Generate WireGuard server/peer configs and peer-IP-to-user mapping."
    )
    parser.add_argument("--endpoint", required=True, help="Server LAN or public IP reachable by peers.")
    parser.add_argument("--port", type=int, default=51820, help="WireGuard UDP listen port.")
    parser.add_argument(
        "--peers",
        required=True,
        help="Comma-separated peer/user names (e.g. alice-phone,bob-laptop).",
    )
    parser.add_argument(
        "--server-conf",
        type=Path,
        default=Path(r"C:\ProgramData\llmgw\ca\wireguard.conf"),
        help="Output mitmproxy wireguard.conf path.",
    )
    parser.add_argument(
        "--out-dir",
        type=Path,
        default=Path("deploy/windows/wireguard-peers"),
        help="Output directory for client .conf files.",
    )
    parser.add_argument(
        "--peers-yaml",
        type=Path,
        default=Path("config/wireguard_peers.yaml"),
        help="Output peer-IP-to-user YAML mapping path.",
    )
    parser.add_argument(
        "--users-yaml",
        type=Path,
        default=None,
        help="Optional config/users.yaml to merge peer tunnel IPs into.",
    )
    args = parser.parse_args(argv)

    peer_list = [p.strip() for p in args.peers.split(",") if p.strip()]
    result = generate_wireguard_configs(
        endpoint_host=args.endpoint,
        endpoint_port=args.port,
        peer_names=peer_list,
        server_conf_path=args.server_conf,
        client_out_dir=args.out_dir,
        peers_yaml_path=args.peers_yaml,
        users_yaml_path=args.users_yaml,
    )
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
