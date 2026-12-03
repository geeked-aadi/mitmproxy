# Edge Proxy Setup Guide (Local CA, Proxy Routing, QUIC Block)

## 1. Generate Local Root CA (Allowlisted Hosts Only)

```bash
bash proxy/setup/generate_ca.sh
```

- Creates `proxy/certs/` (`0700`), `mitmproxy-ca-key.pem` (`0600`), `mitmproxy-ca.pem` (`0600`), and `mitmproxy-ca-cert.pem` (`0644`).
- `proxy/addon.py` implements `tls_clienthello` to set `data.ignore_connection = True` for any SNI not on the host allowlist, so the local CA only signs certificates for allowlisted LLM hosts.
- Install `proxy/certs/mitmproxy-ca-cert.pem` into the client browser/OS trust store.

## 2. Routing Browser Traffic

Choose one of:

- **PAC file** (explicit proxy, allowlist-scoped): point browser/OS PAC URL to `proxy/setup/proxy.pac` (`http://127.0.0.1:8080` for allowlisted hosts, `DIRECT` for everything else).
- **System proxy env**: `source proxy/setup/system_proxy.sh enable 127.0.0.1:8080`.
- **Transparent redirect + QUIC drop** (`nftables`):
  1. Ensure a dedicated `mitmproxy` system user runs `mitmdump --mode transparent --listen-port 8080 --set confdir=proxy/certs -s proxy/addon.py`.
  2. Apply `proxy/setup/nftables.conf` via `bash proxy/setup/apply_nftables.sh apply`.
  3. The `quic_block` / `quic_block_forward` chains drop `udp dport 443` so Chromium/Firefox fall back from HTTP/3 (QUIC) to TCP/HTTPS.
