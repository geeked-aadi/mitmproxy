# Server Troubleshooting & LAN Manual Test Checklist

## Server Troubleshooting
1. **Client isolation test**: From a client on the same Wi-Fi, run `Test-NetConnection <server-lan-ip> -Port 8088` (or `curl http://<server-lan-ip>:8088/proxy.pac`). If it times out while the server is up, disable **AP/Client Isolation** on the Wi-Fi router.
2. **Firewall profile**: Run `Get-NetConnectionProfile` on the server. If `NetworkCategory` is `Public`, firewall rules scoped only to `Private` will block LAN clients. Either switch the NIC to `Private` (`Set-NetConnectionProfile -NetworkCategory Private`) or ensure the supervisor's firewall rule matches the active profile.
3. **DHCP reservation & MAC randomization**: Reserve the server and client IPs in router DHCP, and disable **Private Wi-Fi Address / Random Hardware Addresses** on managed clients so `lan_ip` identity does not drift.
4. **PAC reachability**: Verify `http://<server-lan-ip>:8088/proxy.pac` returns `200 OK` with `application/x-ns-proxy-autoconfig` and lists only allowlisted LLM hosts.
5. **Certificate errors**: Ensure `mitmproxy-ca-cert.pem` is installed in the OS/browser root store (and on iOS, enabled under **Settings → General → About → Certificate Trust Settings**).
6. **ChatGPT bot-protection challenges**: If Cloudflare/bot-protection triggers, capture the request headers, `flow.client_conn` TLS/HTTP2 fingerprint, and HAR/status code; do not attempt to bypass CAPTCHAs.

## Manual LAN Test Checklist (Not Run in Automated Suite)
- [ ] **Windows laptop (Edge only)**: Launch `msedge.exe --user-data-dir=%TEMP%\edge-llmgw --proxy-pac-url=http://<server-lan-ip>:8088/proxy.pac`, trust CA, verify other browsers are unaffected, confirm `/clients/last_seen` updates.
- [ ] **Android phone (same Wi-Fi)**: Set Wi-Fi proxy PAC to `http://<server-lan-ip>:8088/proxy.pac`, install user CA, test in Chrome, confirm device label appears in Panel.
- [ ] **iPhone (same Wi-Fi)**: Install `.mobileconfig`, enable Certificate Trust Settings, test in Safari, confirm device label appears in Panel.
