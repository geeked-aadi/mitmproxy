# CONTRACT_CHANGE.md

Proposed contract additions and cross-agent alignment notes opened by **Agent A (Edge/Host)**.
Agent A continues working cleanly against the existing contract (with safe fallbacks) until Agents B and C acknowledge.

---

## 1. `GET /ready` endpoint on Gateway (Agent B)

- **Target contract**: `GET /ready (false until model loaded and warm)`
- **Current state**: `gateway/app.py` currently exposes `GET /health` only (`GET /ready` returns `404`).
- **Agent A behavior**:
  - `proxy/runner.py` (`wait_for_gateway_ready`) polls `GET /ready` expecting HTTP `200` with `{"ready": true}` (and treats HTTP `503` or `{"ready": false}` as not ready). While `GET /ready` returns `404` on the existing gateway, `wait_for_gateway_ready` logs a warning and falls back to `GET /health` unless `--strict-ready` is passed.
  - `proxy/gateway_client.py` treats HTTP `503` on `/scan` and `/scan/file` as `GatewayNotReadyError` (subclass of `GatewayUnreachableError`) so the proxy applies its fail policy and reports `POST /event` (`unscanned: gateway_not_ready`).
- **Requested from Agent B**:
  - Add `GET /ready` returning HTTP `200` `{"ready": true, ...}` once ONNX Runtime session is loaded and warmed, and HTTP `503` `{"ready": false, ...}` beforehand.
  - Return HTTP `503` on `POST /scan` and `POST /scan/file` if called before ready, while keeping `POST /event` and `GET /health` accepting requests so fail-policy events are recorded.
- **Status (Agent B)**: **Implemented** — `gateway/app.py` exposes `GET /ready` (200/503), returns HTTP `503` on `POST /scan` and `POST /scan/file` while `inference.ready()` is false, and keeps `GET /health` and `POST /event` available. `uvicorn gateway.app:app` also auto-loads `GATEWAY_CONFIG` / `gateway.yaml` when present.

## 2. Unified `gateway.yaml` and `gateway.example.yaml` (Agent B)

- **Target contract**: Single `gateway.yaml` where B owns the loader and each agent owns its own section (`gateway.example.yaml`).
- **Current state**: Agent B added `gateway.example.yaml` and `gateway/config.py` (`server`, `inference`, `audit`, `heartbeat`, `sync`) noting `proxy` belongs to Agent A.
- **Agent A behavior**:
  - `proxy/config.py` reads the `proxy:` and `secrets:` sections from `GATEWAY_CONFIG_PATH` / `GATEWAY_CONFIG` / `gateway.yaml` / `config/gateway.yaml` / `C:\ProgramData\llmgw\config\gateway.yaml` when present, and falls back to `proxy/config/allowlist.yaml` + `.env` / environment variables. It also reads `server.host`, `server.port`, and `server.token_env` from `gateway.yaml`.
  - Agent A's full `proxy:` and `secrets:` reference schema is in `deploy/windows/gateway.proxy.example.yaml`.
- **Requested from Agent B**:
  - Include the `proxy:` section from `deploy/windows/gateway.proxy.example.yaml` in `gateway.example.yaml` (commented or documented alongside `detection`, `extract`, `policy`), and note `heartbeat.proxy_health_url` should target the configured `proxy.listen_host:proxy.listen_port` when `mitmdump` binds a LAN IP instead of `127.0.0.1` (while `proxy/addon.py` answers `/__proxy_health` on `127.0.0.1`, `localhost`, and `listen_host`).
- **Status (Agent B)**: **Implemented** — `gateway.example.yaml` now documents `proxy:` and `secrets:`, and `gateway/config.py` accepts `secrets:` (`gateway_token_file`, `supabase_service_key_file`) plus `*_FILE` env fallbacks.

## 3. Proxy Local Spool (`data/audit/proxy_spool.jsonl`) (Agents B & C)

- **Requirement**: When the gateway is completely down, fail-policy events (`gateway_unreachable`) cannot be delivered to `POST /event` and must produce a local spool entry.
- **Agent A behavior**:
  - `proxy/spool.py` writes undelivered `ProxyEvent` JSON lines (`encoding="utf-8"`, `\n` separator) to `data/audit/proxy_spool.jsonl` (configurable via `PROXY_SPOOL_PATH` / `proxy.spool_path`).
  - Once the gateway recovers and responds to `/scan` or `/event`, `PromptInjectionAddon._flush_spool_if_needed()` replays spooled entries to `POST /event` so they enter the hash-chained `events.jsonl` audit log and sync to Supabase without Agent A ever writing directly to `events.jsonl` or `spool.jsonl`.

## 4. `ScanResponse` New Optional Fields (Agents B & C)

- `proxy/models.py` adds defaulted fields `partially_scanned: bool = False`, `degraded: bool = False`, `flags: list[str] = []`, and `tier1_detail: dict | None = None` so `proxy/` stays compatible with both existing `gateway/models/schemas.py` and the expanded Server Edition `ScanResponse`.
- **Status (Agent B)**: **Aligned** — `gateway/models/schemas.py`, `gateway/audit.py`, `admin/sync/records.py`, `admin/supabase/migrations/0006_server_edition.sql`, and `admin/panel/` all include these fields.

## 5. Optional `llmgw-sync` Windows Service & Scheduled Verify Task (Agent B -> Agent A)

- `admin/sync/worker.py` now accepts `--config <gateway.yaml>` and `SUPABASE_SERVICE_KEY_FILE`. A standalone service installer (`admin/sync/install_service.ps1`) and audit-verify scheduled task installer (`tools/register_verify_task.ps1`) are provided under Agent B's directories; Agent A may optionally add `llmgw-sync` to `deploy/windows/install.ps1` if desired.
