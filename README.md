# Prompt Injection Gateway

A local, tiered application-layer firewall for LLM traffic (`chatgpt.com`, `claude.ai`, `gemini.google.com`, `deepseek.com`, `kimi.com`, and documented LLM APIs), enforced by a transparent/explicit `mitmproxy` edge proxy (`proxy/`), a FastAPI detection gateway (`gateway/`), and a Supabase + React control plane (`admin/`, `shared/`, `tools/`, `eval/`).

> For step-by-step installation, virtual environments, model download, CA setup, and service startup instructions, see **[INSTALL.md](INSTALL.md)**.

---

## 1. Architecture & Components

- **`proxy/` (Agent A — Edge Proxy)**
  - `proxy/addon.py`: `PromptInjectionAddon` for `mitmdump`. Restricts TLS interception (`tls_clienthello`) and HTTP inspection (`request`/`response`) to allowlisted hosts, buffers full request bodies (decoding `gzip`, `br`, `deflate`, `chunked`), enforces pre-scan user blocking via `shared.blocklist_client` (with stub fallback), calls `/scan`, `/scan/file`, `/files/link`, and `/event` on the gateway, and enforces fail policies (fail-closed uploads, fail-open prompts, `403` fallback).
  - `proxy/adapters/`:
    - `base.py`: `SiteAdapter` interface (`match`, `parse`, `reply`, `upload_error`, `extract_upload_file_ids`, `rewrite_request`, `validate_reply`).
    - `api.py`: `ApiAdapter` for `api.openai.com`, `api.anthropic.com`, and `generativelanguage.googleapis.com`.
    - `chatgpt.py`: `ChatGPTAdapter` for `chatgpt.com` and `chat.openai.com` (multipart uploads, file ID extraction, `/backend-api/f/conversation` & `/backend-api/conversation` SSE).
    - `claude.py`: `ClaudeAdapter` for `claude.ai` (multipart uploads, completion SSE).
    - `gemini.py`: `GeminiAdapter` for `gemini.google.com` (uploads and nested `StreamGenerate`/`batchexecute` `f.req` + `)]}'` `wrb.fr` responses).
    - `deepseek.py`: `DeepSeekAdapter` for `chat.deepseek.com` (chat completions and uploads).
    - `kimi.py`: `KimiAdapter` for `kimi.com` / `kimi.moonshot.cn` (chat completions and uploads).
  - `proxy/state.py`: `ConversationState` for `sha256 <-> file_id` tracking and fake message ID / ancestor parent rewriting.
  - `proxy/stubs/`: `stub_gateway.py` and `blocklist_stub.py` for isolated proxy testing.
  - `proxy/replay.py` & `proxy/fixtures/`: Flow-replay regression harness over `.mitm` and `.har` fixtures (`manifest.json` labels all fixtures as `constructed_from_documented_format`).
  - `proxy/setup/`: Local CA generation (`generate_ca.sh`), PAC (`proxy.pac`), system proxy helper (`system_proxy.sh`), and `nftables` transparent redirect + QUIC (`UDP 443`) drop rule (`nftables.conf`, `apply_nftables.sh`).

- **`gateway/` (Agent B — Detection Brain)**
  - `gateway/app.py`: FastAPI HTTP API on `127.0.0.1:8787` implementing `GET /health`, `POST /scan`, `POST /scan/file`, `POST /files/link`, `POST /event`, and `POST /scan/output`, with `X-Gateway-Token` auth, per-IP rate limiting, size caps, and cleared-file tracking.
  - `gateway/extract/`:
    - `extractor.py`: Extracts visible text, hidden/white/tiny text, metadata, and annotations from PDF (`PyMuPDF` or `pypdf` stream/metadata/annotation parser) and DOCX (`python-docx`), source code comments/strings/executables, Jupyter notebooks (cells and stored outputs), images (OCR when `tesseract` is installed), and archives (depth & size limits).
    - `normalizer.py`: NFKC normalization, zero-width/bidi stripping, homoglyph folding, and recursive base64/ROT13/hex/URL decoding (depth 3); original-vs-normalized mismatch is itself a signal.
  - `gateway/tier0.py`: Deterministic regex injection markers and role-spoof rules (< 10 ms target; a hit is final).
  - `gateway/tier1.py`: `protectai/deberta-v3-base-prompt-injection` on ONNX Runtime with sliding window (~400 tokens, 64 overlap) per extracted segment and SHA-256 score caching (with lexical fallback if ONNX weights are absent).
  - `gateway/tier2.py`: Finer-grained second pass of the same DeBERTa-v3 ONNX model (~128 tokens, 32 overlap) run only on grey-zone scores (`0.4` to `0.7`) across each segment alone and decoded/normalized variants; adds evidence and cannot clear a Tier 0 hit.
  - `gateway/output_rail.py`: Detects system-prompt leaks and markdown-image data exfiltration in model outputs.
  - `gateway/policy.py`: Source trust weights, `MONITOR`/`ENFORCE` modes, `flag_mode` (`block` or `warn_and_forward`), per-signal shares, and per-IP severity-weighted bad credit.
  - `gateway/audit.py`: Hash-chained JSONL writer (`data/audit/events.jsonl`), spool path (`data/audit/spool.jsonl`), `config/users.yaml` IP-to-user mapping, and live terminal logging (1-line `ALLOW`, expanded `FLAG`/`BLOCK`).

- **`admin/`, `shared/`, `tools/`, `eval/` (Agent C — Control Plane & Evaluation)**
  - `admin/supabase/`: SQL migrations (`0001_schema.sql`..`0005_credit_compensation.sql`), RLS policies (admin role only), Realtime setup, `apply_migrations.py`, and `seed.py`.
  - `admin/sync/`: Background sync worker (`worker.py`, `records.py`) that tails `events.jsonl` & `spool.jsonl`, syncs `config/users.yaml`, batches `user_activity`, and replays spools with retry/backoff without blocking the gateway.
  - `admin/panel/`: Vite + React + TypeScript + `supabase-js` admin UI (Supabase Auth admin login gate, Realtime request table with polling fallback, detail view with logged `view_flag`/`view_excerpt`/`view_synthetic` reveals, user page with IP history/bad-credit timeline/block & unblock/notes, online users, CSV/JSONL export, audit log).
  - `shared/`: `audit_chain.py`, `blocklist_client.py`, `block_reply.py`, `env.py`, `supabase_rest.py`.
  - `tools/`: `gen_events.py` (synthetic contract-valid events), `verify_chain.py` (local hash-chain & Supabase integrity check), and `reverse_bad_credit.py` (bad-credit reversal utility).
  - `eval/`: Loaders for `deepset/prompt-injections`, `BIPIA`, `InjecAgent`, `AgentDojo`, synthetic poisoned/benign file corpus generator (`eval/generator/files.py`), and benchmark runner (`eval/runner.py`).

---

## 2. Environment Setup (Single Root `.env`)

All components — Python (`gateway/`, `proxy/`, `admin/`, `tools/`, `eval/`) and the Vite React panel (`admin/panel/`, via `envDir: "../.."`) — load from the single `.env` file at the repository root:

```bash
cp .env.example .env
# Fill in SUPABASE_URL, SUPABASE_ANON_KEY, SUPABASE_SERVICE_KEY, SUPABASE_DB_URL,
# GATEWAY_TOKEN, VITE_SUPABASE_URL, VITE_SUPABASE_ANON_KEY
```

- **Security note**: `SUPABASE_SERVICE_KEY` and `SUPABASE_DB_URL` stay server-side only. Vite only exposes `VITE_*` variables (`VITE_SUPABASE_URL`, `VITE_SUPABASE_ANON_KEY`, `VITE_RECENT_LIMIT`, `VITE_POLL_FALLBACK_MS`) to the browser bundle.

---

## 3. Detection Model Setup

Tier 1 and Tier 2 use `protectai/deberta-v3-base-prompt-injection` (Apache 2.0, ONNX format) locally via `onnxruntime` and `tokenizers`:

```bash
HF_HUB_DISABLE_IMPLICIT_TOKEN=1 .venv/bin/hf download \
  protectai/deberta-v3-base-prompt-injection \
  --include "onnx/*" --exclude "onnx/model_optimized.onnx" \
  --local-dir models/deberta-v3-base-prompt-injection
```

Point `DEBERTA_ONNX_DIR=models/deberta-v3-base-prompt-injection/onnx` in `.env` (this is the default).

---

## 4. Edge Proxy Setup (`proxy/setup/`)

### Local Root CA (Allowlisted Hosts Only)

```bash
bash proxy/setup/generate_ca.sh
```

- Creates `proxy/certs/` (`0700`), `mitmproxy-ca-key.pem` (`0600`), `mitmproxy-ca.pem` (`0600`), and `mitmproxy-ca-cert.pem` (`0644`).
- `proxy/addon.py` implements `tls_clienthello` to set `data.ignore_connection = True` for any SNI not on the host allowlist (`proxy/config/allowlist.yaml`).
- Install `proxy/certs/mitmproxy-ca-cert.pem` into the client browser/OS trust store.

### Routing Browser Traffic

Choose one of:

- **PAC file** (explicit proxy, allowlist-scoped): point browser/OS PAC URL to `proxy/setup/proxy.pac` (`http://127.0.0.1:8080` for allowlisted hosts, `DIRECT` for everything else).
- **System proxy env**: `source proxy/setup/system_proxy.sh enable 127.0.0.1:8080`.
- **Transparent redirect + QUIC drop** (`nftables`):
  1. Run `mitmdump --mode transparent --listen-port 8080 --set confdir=proxy/certs -s proxy/addon.py` under a dedicated `mitmproxy` system user.
  2. Apply `proxy/setup/nftables.conf` via `bash proxy/setup/apply_nftables.sh apply` (drops `udp dport 443` so browsers fall back from HTTP/3 QUIC to TCP/HTTPS).

---

## 5. Run Commands

### Gateway (`gateway/`)

```bash
# Start live detection gateway on 127.0.0.1:8787
.venv/bin/uvicorn gateway.app:app --host 127.0.0.1 --port 8787

# Run gateway tests
.venv/bin/python -m pytest gateway/tests -v
```

### Edge Proxy (`proxy/`)

```bash
# Run proxy unit & integration tests (using proxy/.venv)
proxy/.venv/bin/pytest proxy/tests -v

# Run flow-replay regression suite
proxy/.venv/bin/python -m proxy.replay --fixtures proxy/fixtures

# Run stub gateway locally (for isolated proxy testing)
GATEWAY_TOKEN=dev-token proxy/.venv/bin/uvicorn proxy.stubs.stub_gateway:app --host 127.0.0.1 --port 8787

# Run mitmdump with the edge addon (explicit proxy on port 8080)
GATEWAY_URL=http://127.0.0.1:8787 GATEWAY_TOKEN=dev-token \
  proxy/.venv/bin/mitmdump --listen-port 8080 --set confdir=proxy/certs -s proxy/addon.py
```

### Control Plane & Admin Panel (`admin/`, `shared/`, `tools/`)

```bash
# Apply SQL migrations and seed sample/admin data
.venv/bin/python -m admin.supabase.apply_migrations
.venv/bin/python -m admin.supabase.seed

# Generate synthetic contract-valid audit events
.venv/bin/python -m tools.gen_events --count 25

# Run background sync worker
.venv/bin/python -m admin.sync.worker

# Verify local SHA-256 hash chain (add --supabase to compare against Supabase rows)
.venv/bin/python -m tools.verify_chain

# Admin panel (create admin user in Supabase Auth, then set app_metadata.role = "admin")
# SQL: update auth.users set raw_app_meta_data = raw_app_meta_data || '{"role": "admin"}'::jsonb where email = 'admin@example.org';
npm --prefix admin/panel run dev        # http://localhost:5173
npm --prefix admin/panel run typecheck  # tsc -b --noEmit
npm --prefix admin/panel run build      # production bundle in admin/panel/dist/

# Run control-plane tests
.venv/bin/python -m pytest admin shared eval tools
```

### Evaluation Harness (`eval/`)

`eval/loaders/public.py` fetches public datasets on demand into `data/eval/sources/<name>/`:
- `deepset/prompt-injections` (Apache-2.0, 662 rows)
- `microsoft/BIPIA` (MIT; email/table/code splits)
- `uiuc-kang-lab/InjecAgent` (MIT)
- `ethz-spylab/agentdojo` (MIT)

```bash
# Generate synthetic poisoned/benign files (PDF, DOCX, code, notebooks)
.venv/bin/python -m eval.generator.files --out-dir data/eval/generated --tune-fraction 0.5

# Run evaluation against the in-process stub gateway (held-out split)
.venv/bin/python -m eval.runner --sources generated --split heldout --stub \
  --out-csv data/eval/report.csv --out-md data/eval/report.md

# Run evaluation against the live gateway on 127.0.0.1:8787
.venv/bin/python -m eval.runner --sources all --split heldout \
  --out-csv data/eval/report.csv --out-md data/eval/report.md

# Run eval unit and integration tests
.venv/bin/python -m pytest eval
```

---

## 6. Frozen Contract Clarifications

(Consolidated from `CONTRACT_CHANGE.md`, opened 2026-12-03.)

1. **Audit hash definition (`shared/audit_chain.py`)**:
   ```
   GENESIS = "0" * 64
   payload = json.dumps(record_without_audit_hash, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
   audit_hash = sha256(prev_hash.encode("utf-8") + b"\n" + payload.encode("utf-8")).hexdigest()
   ```
   `audit_hash` is lowercase 64-character hex and covers every field of the request record except `audit_hash` itself (`prev_hash`, `request_id`, `ts`, `excerpt`, `synthetic_text`, etc.). `gateway/audit.py` uses `shared.audit_chain.ChainWriter`.

2. **Spool marker format (`data/audit/spool.jsonl`)**:
   Each line is either `{"request_id": "...", "queued_at": "...", "reason": "supabase_unreachable"}` or a full request record. `admin/sync/worker.py` reads and deduplicates on `request_id` without modifying or truncating it.

3. **`requests."user"` column name**:
   `user` is reserved in Postgres, so migrations quote `"user"`. PostgREST and `supabase-js` expose it as the JSON key `user`.

4. **Ownership of sync checkpoints**:
   `admin/sync/worker.py` stores offsets in `data/sync/state.json` and detects file truncation/inode rotation automatically, relying on `request_id` upserts for idempotency.

5. **Request IDs**:
   `request_id` is an opaque primary key (`req-<12 hex>`, UUID hex, etc.).

---

## 7. Verification Status

- **Verified locally**:
  - `gateway/` HTTP server, extractor/normalizer, Tier 0/1/2, output rail, policy engine, hash-chained audit writer, and `gateway/tests/`.
  - `proxy/` 26/26 unit/integration tests, 22/22 flow-replay fixtures (`api`, `chatgpt`, `claude`, `gemini`), CA generation permissions, and `mitmproxy==12.3.1` addon loading.
  - `admin/sync/`, `shared/`, `tools/`, and `eval/` unit/stub tests.
  - `admin/panel/` TypeScript typecheck (`tsc -b --noEmit`) and production Vite build (`vite build`) reading from root `.env`.
- **Requires live external services / hardware**:
  - Live Supabase PostgreSQL migrations, RLS, Realtime delivery, and `verify_chain --supabase` (`test_schema_rls.py` skips 10 DB tests when `PIG_TEST_DSN` is unset).
  - Live browser traffic captures against authenticated `chatgpt.com`, `claude.ai`, and `gemini.google.com` sessions.
  - Host kernel `nftables` / `UDP 443` QUIC drop rule (`apply_nftables.sh`).
  - Image/PDF OCR (`tesseract` binary + `pytesseract` not installed in container).
