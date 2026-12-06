# Prompt Injection Gateway — Admin Guide & Device Onboarding

## Connection Modes
- **proxy**: `mitmdump` regular mode bound to configured LAN and Tailscale addresses (TCP `8080`), with PAC/onboarding on TCP `8088`. Device identity is resolved by source IP.
- **wireguard**: `mitmproxy` WireGuard full-tunnel mode (one UDP port and key file per active device). Works for iPhone off Wi-Fi (cellular) and any Android browser.
- **both**: Runs both regular proxy and per-device WireGuard listeners simultaneously.

## Network, DHCP, & Firewall Notes
- **DHCP reservations & MAC randomization**: For `proxy_ip` devices on LAN Wi-Fi, assign DHCP reservations and disable per-SSID private/randomized MAC addresses on managed devices so IP-to-user mapping remains stable.
- **Tailscale & Firewall scoping**: TCP `8080` and `8088` are scoped by the supervisor to configured LAN (`192.168.0.0/16`, `10.0.0.0/8`) and Tailscale (`100.64.0.0/10`) CIDRs. WireGuard UDP ports are open to `Any` so mobile clients can connect off Wi-Fi.
- **DNS-over-HTTPS (DoH) & Private DNS**: Android Private DNS and browser DoH can bypass DNS-based routing, though full-tunnel WireGuard still captures TCP/UDP traffic. Disable QUIC/HTTP3 (`http3=false` is set automatically in WireGuard mode).
- **Native apps**: Many native mobile apps use certificate pinning and will fail TLS interception; browser-based LLM access is the supported target.
- **What the server sees in WireGuard mode**: All device IP traffic routes through the server while the tunnel is active; `mitmproxy` only intercepts allowlisted LLM hosts and passes through other traffic.

## Manual Test Checklist (Not Run in Automated Suite)
- [ ] **Windows laptop (LAN / Tailscale)**: Install CA cert, configure PAC `http://<server>:8088/proxy.pac`, verify `/clients/last_seen` reports "Seen by the gateway N seconds ago".
- [ ] **Android phone (Cromite / WireGuard)**: Install CA cert (user store / Cromite), test Wi-Fi proxy and cellular WireGuard tunnel.
- [ ] **iPhone (Safari / WireGuard)**: Install `.mobileconfig` (CA + optional Wi-Fi PAC), trust root cert in Settings → General → About → Certificate Trust Settings, test Wi-Fi PAC and cellular WireGuard tunnel.
