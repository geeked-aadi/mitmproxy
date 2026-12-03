#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CONF="${SCRIPT_DIR}/nftables.conf"

ACTION="${1:-apply}"
case "${ACTION}" in
  apply)
    sudo nft -f "${CONF}"
    echo "Applied pgw_edge nftables rules (TCP 80/443 -> 8080, UDP 443 QUIC drop)."
    ;;
  remove)
    sudo nft delete table inet pgw_edge 2>/dev/null || true
    echo "Removed pgw_edge nftables table."
    ;;
  status)
    sudo nft list table inet pgw_edge
    ;;
  *)
    echo "Usage: $0 {apply|remove|status}" >&2
    exit 1
    ;;
esac
