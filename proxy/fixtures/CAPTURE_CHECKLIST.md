# Live Traffic Capture Checklist (Untested Formats)

All fixtures currently in `proxy/fixtures/` (`api`, `chatgpt`, `claude`, `gemini`) have:
- `"captured_live": false`
- `"origin": "constructed_from_documented_format"`

Per project rules, **request and response formats must not be invented** where real captured flows are absent. Below is the exact status of adapter coverage and the checklist for capturing real browser flows.

---

## 1. Current Verification Matrix

| Site / Adapter | Existing Fixture File | Origin | Multi-Step Upload / Storage Host | Untested Against Live Captures |
|---|---|---|---|---|
| **API** (`api.openai.com`, `api.anthropic.com`, `generativelanguage.googleapis.com`) | `api.mitm`, `api.har` (5 flows) | Constructed from documented REST/SSE specs | Direct `/v1/files`, `/upload/*` | Live OpenAI `/v1/responses`, live Gemini `:streamGenerateContent?alt=sse`, live error/rate-limit bodies |
| **ChatGPT** (`chatgpt.com`, `chat.openai.com`) | `chatgpt.mitm`, `chatgpt.har` (2 flows) | Constructed from documented web-UI shapes | Code handles `/backend-api/files` reservation -> `files.oaiusercontent.com` PUT (`?comp=block` / `?comp=blocklist`) -> `/uploaded`, covered by unit tests | **All live flows**: Cloudflare/bot TLS fingerprint behavior, real `/backend-api/f/conversation` SSE event structure (including `delta_encoding` / v1 frames), real Azure Blob / `files.oaiusercontent.com` headers & finalization payload |
| **Claude** (`claude.ai`) | `claude.mitm`, `claude.har` (2 flows) | Constructed from documented web-UI shapes | Code handles `/upload`, `/convert_document` | **All live flows**: real `/api/organizations/<org>/upload` or signed S3/R2 upload step if used, `/completion` vs `/retry_completion` JSON schema & SSE frames |
| **Gemini** (`gemini.google.com`) | `gemini.mitm`, `gemini.har` (2 flows) | Constructed from documented web-UI shapes | `content-push.sandbox.google.com` & `push.clients6.google.com` in allowlist; Scotty `x-goog-upload-command` covered by unit tests | **All live flows**: real `StreamGenerate` `f.req` array indices, `batchexecute` RPCs, real `content-push.sandbox.google.com` / `push.clients6.google.com` `x-goog-upload-*` handshake headers & response body |
| **DeepSeek** (`chat.deepseek.com`, `api.deepseek.com`) | **None** | Unit tests only (`test_deepseek_and_kimi.py`) | Direct `/api/v0/file/upload_file` | **No `.mitm`/`.har` fixture in repo**: live PoW/auth headers, upload response IDs, `/api/v0/chat/completion` SSE shape |
| **Kimi** (`kimi.moonshot.cn`, `www.kimi.com`, `kimi.com`) | **None** | Unit tests only (`test_deepseek_and_kimi.py`) | Presigned OSS (`*.tos-cn-beijing.volces.com`) in unit tests | **No `.mitm`/`.har` fixture in repo**: live `/api/pre-sign-url` response fields, storage host domain, `/apiv2/.../Chat` Connect-RPC framing |

---

## 2. Capture Procedure (Windows Server + Test Client)

Run `mitmdump` temporarily in capture mode on a test host with `--set flow_detail=0` and save flows directly to `.mitm`:

```powershell
# Capture ChatGPT (including files.oaiusercontent.com):
mitmdump --mode regular@<LAN_IP>:8080 --set confdir=C:\ProgramData\llmgw\ca `
  --allow-hosts "^(?:chatgpt\.com|chat\.openai\.com|files\.oaiusercontent\.com)(?::\d+)?$" `
  -w proxy\fixtures\live_chatgpt.mitm
```

### Per-Site Capture Checklist

For each site (`ChatGPT`, `Claude`, `Gemini`, `DeepSeek`, `Kimi`), log in through a real browser configured with `proxy.pac` + the trusted local CA and record:

- [ ] **Login & session persistence**: Confirm bot-protection / Cloudflare challenges pass through the proxy TLS fingerprint without infinite loops.
- [ ] **Plain text prompt + streamed reply**: Send `"hi"` and a multi-paragraph prompt; verify SSE `Content-Type` (`text/event-stream`) and chunk arrival timing.
- [ ] **Follow-up turn in same conversation**: Verify `parent_message_id` / `conversation_id` / message list structure.
- [ ] **File upload (small PDF/TXT, < 100 KB)**: Capture every request from file picker/drag-drop through upload completion, noting:
  - [ ] Step 1 metadata/reservation request URL & JSON response (check for `upload_url` / storage hostname!).
  - [ ] Step 2 bytes upload host, HTTP method (`PUT`/`POST`), query params (`comp=block`, `upload_id`), headers (`x-goog-upload-*`, `Content-Range`).
  - [ ] Step 3 finalize/confirm request URL & returned `file_id` / `file_uuid` / `asset_pointer`.
- [ ] **Large/chunked upload (> 10 MB, if supported)**: Capture multi-chunk sequence (`?comp=block` + `?comp=blocklist` or `x-goog-upload-command: upload, finalize`).
- [ ] **Prompt referencing uploaded file**: Send a prompt with the attachment so we verify the exact field where `file_id` is referenced.
- [ ] **Sanitize before committing**: Strip `Cookie`, `Authorization`, and `Set-Cookie` headers from captured `.mitm`/`.har` files before adding them to `proxy/fixtures/`, then re-run `python -m proxy.replay --fixtures proxy/fixtures`.
