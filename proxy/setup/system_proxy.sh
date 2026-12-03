#!/usr/bin/env bash
set -euo pipefail

# Configure or clear explicit system/shell proxy variables for Prompt Injection Gateway.
# Usage:
#   source proxy/setup/system_proxy.sh enable [host:port]
#   source proxy/setup/system_proxy.sh disable

ACTION="${1:-enable}"
PROXY_ADDR="${2:-127.0.0.1:8080}"

case "${ACTION}" in
  enable)
    export HTTP_PROXY="http://${PROXY_ADDR}"
    export HTTPS_PROXY="http://${PROXY_ADDR}"
    export NO_PROXY="127.0.0.1,localhost,::1"
    export http_proxy="${HTTP_PROXY}"
    export https_proxy="${HTTPS_PROXY}"
    export no_proxy="${NO_PROXY}"
    echo "Enabled proxy environment: ${HTTPS_PROXY} (NO_PROXY=${NO_PROXY})"
    ;;
  disable)
    unset HTTP_PROXY HTTPS_PROXY NO_PROXY http_proxy https_proxy no_proxy
    echo "Cleared proxy environment variables."
    ;;
  *)
    echo "Usage: source $0 {enable [host:port]|disable}" >&2
    return 1 2>/dev/null || exit 1
    ;;
esac
