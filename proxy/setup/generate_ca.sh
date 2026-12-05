#!/usr/bin/env bash
set -euo pipefail

# Generate a local root CA for mitmproxy with restricted permissions.
# TLS interception is restricted to allowlisted LLM hosts by proxy/addon.py (tls_clienthello).

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CERT_DIR="${1:-${SCRIPT_DIR}/../certs}"

umask 077
mkdir -p "${CERT_DIR}"
chmod 700 "${CERT_DIR}"

KEY_PATH="${CERT_DIR}/mitmproxy-ca-key.pem"
CERT_PATH="${CERT_DIR}/mitmproxy-ca-cert.pem"
COMBINED_PATH="${CERT_DIR}/mitmproxy-ca.pem"

if [[ -f "${COMBINED_PATH}" && -f "${CERT_PATH}" ]]; then
  echo "CA already exists in ${CERT_DIR}; refusing to overwrite."
  exit 0
fi

openssl genrsa -out "${KEY_PATH}" 4096
chmod 600 "${KEY_PATH}"

openssl req -x509 -new -nodes \
  -key "${KEY_PATH}" \
  -sha256 -days 825 \
  -subj "/CN=Prompt Injection Gateway Local CA/O=Prompt Injection Gateway/OU=Edge Proxy" \
  -addext "basicConstraints=critical,CA:TRUE,pathlen:0" \
  -addext "keyUsage=critical,keyCertSign,cRLSign" \
  -out "${CERT_PATH}"
chmod 644 "${CERT_PATH}"

cat "${KEY_PATH}" "${CERT_PATH}" > "${COMBINED_PATH}"
chmod 600 "${COMBINED_PATH}"

echo "Generated local CA in ${CERT_DIR}:"
echo "  Private key (0600): ${KEY_PATH}"
echo "  Combined PEM (0600): ${COMBINED_PATH}"
echo "  Public cert (0644): ${CERT_PATH}"
echo ""
echo "Run mitmdump with: --set confdir=${CERT_DIR}"
echo "Install ${CERT_PATH} into client browsers/OS trust store only."
