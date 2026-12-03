# Prompt Injection Gateway — Edge Proxy (`proxy/`)

Owner: **Agent A (Edge)**

## Components

- `proxy/addon.py`: `PromptInjectionAddon` for `mitmdump`. Restricts TLS interception (`tls_clienthello`) and HTTP inspection (`request`/`response`) to allowlisted hosts, buffers full request bodies (decoding `gzip`, `br`, `deflate`, `chunked`), enforces pre-scan user blocking via `shared.blocklist_client` (with stub fallback), calls `/scan`, `/scan/file`, `/files/link`, and `/event` on the gateway, and enforces fail policies (fail-closed uploads, fail-open prompts, `403` fallback).
- `proxy/adapters/`:
  - `base.py`: `SiteAdapter` interface (`match`, `parse`, `reply`, `upload_error`, `extract_upload_file_ids`, `rewrite_request`, `validate_reply`).
  - `api.py`: `ApiAdapter` for `api.openai.com`, `api.anthropic.com`, and `generativelanguage.googleapis.com`.
  - `chatgpt.py`: `ChatGPTAdapter` for `chatgpt.com` and `chat.openai.com` (multipart uploads, file ID extraction, `/backend-api/f/conversation` & `/backend-api/conversation` SSE).
  - `claude.py`: `ClaudeAdapter` for `claude.ai` (multipart uploads, completion SSE).
  - `gemini.py`: `GeminiAdapter` for `gemini.google.com` (uploads and nested `StreamGenerate`/`batchexecute` `f.req` + `)]}'` `wrb.fr` responses).
- `proxy/state.py`: `ConversationState` for `sha256 <-> file_id` tracking and fake message ID / ancestor parent rewriting.
- `proxy/stubs/`:
  - `stub_gateway.py`: FastAPI stub implementing `/health`, `/scan`, `/scan/file`, `/files/link`, `/event` with scripted `ALLOW`/`FLAG`/`BLOCK`/slow/down behavior and uncleared `file_id` enforcement.
  - `blocklist_stub.py`: In-memory stub matching `shared.blocklist_client.BlockList`.
- `proxy/replay.py` & `proxy/fixtures/`: Flow-replay harness over `.mitm` and `.har` fixtures (`manifest.json` labels all fixtures as `constructed_from_documented_format`).
- `proxy/setup/`: Local CA generation (`generate_ca.sh`), PAC (`proxy.pac`), system proxy helper (`system_proxy.sh`), and `nftables` transparent redirect + QUIC (`UDP 443`) drop rule (`nftables.conf`, `apply_nftables.sh`, `SETUP.md`).

## Run Commands

Run tests (using `proxy/.venv`):
```bash
proxy/.venv/bin/pytest proxy/tests -v
```

Run flow-replay regression suite:
```bash
proxy/.venv/bin/python -m proxy.replay --fixtures proxy/fixtures
```

Run stub gateway locally:
```bash
GATEWAY_TOKEN=dev-token proxy/.venv/bin/uvicorn proxy.stubs.stub_gateway:app --host 127.0.0.1 --port 8787
```

Run `mitmdump` with the edge addon (explicit proxy on port 8080):
```bash
GATEWAY_URL=http://127.0.0.1:8787 GATEWAY_TOKEN=dev-token \
  proxy/.venv/bin/mitmdump --listen-port 8080 --set confdir=proxy/certs -s proxy/addon.py
```

Generate restricted local CA:
```bash
bash proxy/setup/generate_ca.sh
```

## Verified vs Not Verified

### Verified
- **Unit & integration test suite (`pytest proxy/tests -v`)**: 16/16 tests pass against in-process `StubGateway` (`ASGITransport`) and `StubBlockList`:
  - `tls_clienthello` ignores non-allowlisted SNIs and intercepts allowlisted SNIs.
  - `ALLOW` and `MONITOR` mode forward byte-identical requests (including `gzip`, `br`, `chunked` bodies).
  - `FLAG` (`warn_forward`) forwards unchanged.
  - `BLOCK` on `api`, `chatgpt`, `claude`, and `gemini` prompts produces site-formatted synthetic replies with the fixed text `"This request is flagged ({reason}) and is not being forwarded further."`.
  - `BLOCK` on uploads produces site-formatted 4xx upload errors; `ALLOW` on uploads extracts site `file_id` from upstream responses and calls `POST /files/link`; prompts referencing uncleared `file_id`s are blocked with the filename/ID in `reason`.
  - Fake message IDs issued in synthetic replies are recorded and stripped/rewritten back to the real parent ID on subsequent turns for `chatgpt`, `claude`, and `gemini`.
  - Blocked users (`StubBlockList`) receive `"Access to this service has been disabled by the administrator."` before scanning and emit `POST /event` (`user_blocked`), while retaining the last known blocklist during simulated Supabase outages.
  - Fail policies: gateway timeout/down, unrecognised allowlisted requests, and missing reply templates (`403 fallback`) all emit `POST /event` and fail-closed on uploads / fail-open on prompts.
- **Flow replay (`python -m proxy.replay --fixtures proxy/fixtures`)**: 22/22 flows across 8 `.mitm` and `.har` files (`api`, `chatgpt`, `claude`, `gemini`) parse 100.0% (22/22) and validate synthetic replies 100.0% (12/12) and upload errors 100.0% (10/10).
- **CA generation (`bash proxy/setup/generate_ca.sh`)**: Verified certificate creation with `0700` directory, `0600` private key/PEM, and `0644` public cert permissions.
- **Addon loading**: Verified `proxy/addon.py` imports and instantiates `PromptInjectionAddon` under `mitmproxy==12.3.1`.

### Not Verified
- **Live browser captures & live upstream LLM sites**: Fixtures in `proxy/fixtures/` are constructed from documented formats (`captured_live: false`), not captured from live `chatgpt.com`, `claude.ai`, or `gemini.google.com` browser sessions (blocked by offline/sandbox environment and lack of authenticated sessions).
- **Live `nftables` kernel application & QUIC drop**: `proxy/setup/nftables.conf` and `apply_nftables.sh` were not applied to the host kernel (`sudo nft`) inside the sandbox.
- **Live integration with Agent B's `gateway/` and Agent C's `shared/blocklist_client.py`**: Tested against `StubGateway` and `StubBlockList` only.
- **End-to-end proxy latency**: Not measured.
