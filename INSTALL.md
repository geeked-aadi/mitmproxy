# Installation & Initialization Guide

This guide covers cloning, installing dependencies, configuring environment variables, downloading the Hugging Face DeBERTa-v3 ONNX model, initializing the edge proxy and Supabase control plane, and verifying the installation for **Prompt Injection Gateway**.

---

## 1. Prerequisites

Ensure the following tools are installed on your system:

- **Python** `>= 3.11` (with `venv` and `pip`)
- **Node.js** `>= 18` and **npm** (for the React + Vite admin panel in `admin/panel/`)
- **OpenSSL** (for generating the local mitmproxy root CA)
- **Git**

Optional system dependencies:
- **`tesseract-ocr`** — Required only if you want OCR text extraction from images and scanned PDFs (`pytesseract` is included in Python dependencies, but the `tesseract` binary must be installed separately).
- **`nftables`** — Required only for Linux transparent proxy mode (`proxy/setup/apply_nftables.sh`).
- **Supabase project** — Required for the control plane, Postgres audit storage, Realtime dashboard, and admin authentication (local gateway/proxy testing works without it).

---

## 2. Clone & Initialize Python / Node Environments

### 2.1 Clone the Repository

```bash
git clone <YOUR_REPO_URL> mitimproxy
cd mitimproxy
```

### 2.2 Root Python Environment (Gateway, Admin, Tools, Eval)

Create the root virtual environment and install the project in editable mode along with `pytest`:

```bash
python3 -m venv .venv
.venv/bin/pip install --upgrade pip
.venv/bin/pip install -e . pytest
```

This installs dependencies from `pyproject.toml`, including:
- **Gateway**: `fastapi`, `uvicorn`, `python-multipart`, `pydantic`, `PyYAML`, `httpx`
- **Document & OCR extractors**: `pypdf`, `pdfplumber`, `PyMuPDF`, `python-docx`, `pytesseract`
- **ML / Hugging Face**: `onnxruntime`, `tokenizers`, `numpy`, `huggingface_hub`

### 2.3 Edge Proxy Python Environment (`proxy/.venv`)

The mitmproxy edge addon uses its own virtual environment defined in `proxy/pyproject.toml`:

```bash
python3 -m venv proxy/.venv
proxy/.venv/bin/pip install --upgrade pip
proxy/.venv/bin/pip install -e "./proxy[dev]"
```

### 2.4 Admin Panel Node Dependencies

Install the frontend dependencies for `admin/panel/`:

```bash
npm --prefix admin/panel install
```

---

## 3. Environment Configuration (`.env`)

All Python services and the Vite admin panel (`envDir: "../.."`) load configuration from a single `.env` file at the repository root.

```bash
cp .env.example .env
```

Edit `.env` and configure the required values:

1. **Gateway & Proxy**:
   - `GATEWAY_TOKEN` — Shared secret sent by the proxy in `X-Gateway-Token` (e.g., generate with `openssl rand -hex 32`).
   - `GATEWAY_URL` — Defaults to `http://127.0.0.1:8787`.
   - `GATEWAY_MODE` — `MONITOR` (log detections without blocking) or `ENFORCE` (actively block/warn).
   - `FLAG_MODE` / `FILE_FLAG_MODE` — Defaults to `block` for files and tool outputs.
   - `DEBERTA_ONNX_DIR` — Defaults to `models/deberta-v3-base-prompt-injection/onnx`.

2. **Supabase Control Plane** (needed for `admin/supabase/`, `admin/sync/`, `admin/panel/`):
   - `SUPABASE_URL` — Your Supabase project URL.
   - `SUPABASE_ANON_KEY` — Public anon key.
   - `SUPABASE_SERVICE_KEY` — Server-only service role key (never exposed to the browser).
   - `SUPABASE_DB_URL` — Direct Postgres connection string for migrations and seeding.
   - `VITE_SUPABASE_URL` & `VITE_SUPABASE_ANON_KEY` — Same URL and anon key, exposed to the Vite frontend bundle.

3. **IP-to-User Mapping**:
   Update `config/users.yaml` to map client IP addresses to usernames for audit attribution:
   ```yaml
   "127.0.0.1": "local-admin"
   "10.0.0.10": "analyst"
   ```

---

## 4. Install the Hugging Face Model

Tier 1 (`gateway/tier1.py`) and Tier 2 (`gateway/tier2.py`) run **`protectai/deberta-v3-base-prompt-injection`** (Apache 2.0, ONNX format) locally on CPU via `onnxruntime` and `tokenizers` (`gateway/deberta.py`).

### 4.1 Download the ONNX Model

Use the Hugging Face CLI installed in `.venv` (`huggingface_hub`) to download only the required ONNX files (~715 MB, skipping the redundant `model_optimized.onnx`):

```bash
HF_HUB_DISABLE_IMPLICIT_TOKEN=1 .venv/bin/hf download \
  protectai/deberta-v3-base-prompt-injection \
  --include "onnx/*" --exclude "onnx/model_optimized.onnx" \
  --local-dir models/deberta-v3-base-prompt-injection
```

> [!TIP]
> `HF_HUB_DISABLE_IMPLICIT_TOKEN=1` avoids authentication errors if an expired or unrelated Hugging Face token is cached in your shell environment, since `protectai/deberta-v3-base-prompt-injection` is a public model.

### 4.2 Verify the Model Files

Confirm that `models/deberta-v3-base-prompt-injection/onnx/` contains:
- `model.onnx` (~705 MB)
- `tokenizer.json` (~8.3 MB)
- `config.json`
- `spm.model`, `tokenizer_config.json`, `special_tokens_map.json`, `added_tokens.json`

Ensure `.env` points to this directory:
```dotenv
DEBERTA_ONNX_DIR=models/deberta-v3-base-prompt-injection/onnx
```

### 4.3 Optional: Using the v2 Model

If you want to use `protectai/deberta-v3-base-prompt-injection-v2` instead:

```bash
HF_HUB_DISABLE_IMPLICIT_TOKEN=1 .venv/bin/hf download \
  protectai/deberta-v3-base-prompt-injection-v2 \
  --include "onnx/*" --exclude "onnx/model_optimized.onnx" \
  --local-dir models/deberta-v3-base-prompt-injection-v2
```

Then update `.env`:
```dotenv
DEBERTA_ONNX_DIR=models/deberta-v3-base-prompt-injection-v2/onnx
```

> [!NOTE]
> If the ONNX files are absent or `DEBERTA_ONNX_DIR` is set to `none`/`off`/`disabled`, `gateway/deberta.py` automatically falls back to a lightweight lexical heuristic (`lexical_fallback_score`) so tests and smoke checks still run without the weights.

---

## 5. Edge Proxy & Local Root CA Setup

### 5.1 Generate the Local Root CA

```bash
bash proxy/setup/generate_ca.sh
```

This creates `proxy/certs/` (`0700`) containing:
- `mitmproxy-ca-key.pem` (`0600`)
- `mitmproxy-ca.pem` (`0600`)
- `mitmproxy-ca-cert.pem` (`0644`)

Install `proxy/certs/mitmproxy-ca-cert.pem` into your browser or OS trust store. `proxy/addon.py` restricts TLS interception (`tls_clienthello`) strictly to hosts listed in `proxy/config/allowlist.yaml`.

### 5.2 Choose a Traffic Routing Mode

- **PAC File (Explicit Proxy)**: Point your browser/OS PAC URL to `proxy/setup/proxy.pac` (routes allowlisted LLM hosts through `127.0.0.1:8080` and sends all other traffic `DIRECT`).
- **System Proxy Env**:
  ```bash
  source proxy/setup/system_proxy.sh enable 127.0.0.1:8080
  ```
- **Transparent Mode (`nftables` + QUIC drop)**:
  ```bash
  sudo bash proxy/setup/apply_nftables.sh apply
  ```

---

## 6. Initialize Supabase Control Plane (Optional)

If you are running the full control plane and admin UI:

```bash
# 1. Apply SQL migrations (0001_schema.sql .. 0005_credit_compensation.sql)
.venv/bin/python -m admin.supabase.apply_migrations

# 2. Seed initial sample/admin data
.venv/bin/python -m admin.supabase.seed
```

Create an admin user in **Supabase Auth**, then grant the `admin` role in SQL:

```sql
update auth.users
set raw_app_meta_data = raw_app_meta_data || '{"role": "admin"}'::jsonb
where email = 'admin@example.org';
```

---

## 7. Verify Installation & Start Services

### 7.1 Run Test Suites

```bash
# Gateway tests
.venv/bin/python -m pytest gateway/tests -v

# Control plane, shared, eval, and tools tests
.venv/bin/python -m pytest admin shared eval tools

# Edge proxy unit & integration tests
proxy/.venv/bin/pytest proxy/tests -v

# Edge proxy flow-replay regression suite
proxy/.venv/bin/python -m proxy.replay --fixtures proxy/fixtures

# Admin panel TypeScript check & production build check
npm --prefix admin/panel run typecheck
npm --prefix admin/panel run build
```

### 7.2 Start the Services

Open separate terminals for each component:

```bash
# 1. Detection Gateway (127.0.0.1:8787)
.venv/bin/uvicorn gateway.app:app --host 127.0.0.1 --port 8787

# 2. Edge Proxy (127.0.0.1:8080)
proxy/.venv/bin/mitmdump --listen-port 8080 --set confdir=proxy/certs -s proxy/addon.py

# 3. Background Audit Sync Worker (requires Supabase)
.venv/bin/python -m admin.sync.worker

# 4. Admin Panel Dev Server (http://localhost:5173)
npm --prefix admin/panel run dev
```

Verify the gateway is healthy and using the ONNX model:

```bash
curl -s http://127.0.0.1:8787/health
```

---

## 8. Git Ignore & Repository Hygiene

`.gitignore` is configured to exclude local runtime state, downloaded models, secrets, and build artifacts so the repository stays clean:

- **Python**: `__pycache__/`, `*.py[cod]`, `*.egg-info/`, `.venv/`, `venv/`, `.pytest_cache/`, `.mypy_cache/`, `.ruff_cache/`, `.coverage`, `htmlcov/`
- **Node / TypeScript**: `node_modules/`, `dist/`, `.vite/`, `*.tsbuildinfo`
- **Secrets & Certs**: `.env`, `.env.local`, `.env.*.local`, `*.pem`, `*.key`, `proxy/certs/`
- **Models & Local Data**: `models/`, `data/audit/*.jsonl`, `data/sync/`, `data/eval/`, `data/.tmp/`
- **Editor / IDE / OS**: `.kilo/`, `.DS_Store`, `Thumbs.db`, `*.swp`, `*.swo`, `*~`, `*.log`

If `admin/panel/tsconfig.tsbuildinfo` was previously tracked before updating `.gitignore`, untrack it without deleting the local file:

```bash
git rm --cached admin/panel/tsconfig.tsbuildinfo
```
