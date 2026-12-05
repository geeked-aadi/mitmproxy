# Server Edition Cleanup Inventory

## Inventory Basis

- Checkout: `D:\mitimproxy`, branch `main`; starting HEAD `5bace2b` (`system ready`). The requested tag did not exist.
- Initial checkpoint: commit `e1e3569` (`Checkpoint before server cleanup`), tag `pre-cleanup`. It records the three pre-existing setup-script file-mode changes only. No `.env`, local certificate, audit data, model weights, ignored files, or `.vscode` files were staged.
- Tracked inventory: 143 files, listed individually below with byte sizes. Ignored build/environment trees and untracked local data are inventoried separately; they are not staged or modified.
- No tracked CI workflow, Dockerfile, Windows service definition, systemd unit, or additional test-runner configuration was found. The root pytest configuration covers the repository; `proxy/pyproject.toml` also defines proxy-local pytest settings.

## Entry Points and Reference Graph

| Surface | Entry point / command | Evidence |
|---|---|---|
| mitmdump addon | `mitmdump -s proxy/addon.py` | README and addon module |
| FastAPI gateway | `uvicorn gateway.app:app --host 127.0.0.1 --port 8787` | README and app |
| Evaluation | `python -m eval.runner`; `python -m eval.short_eval`; generators under `eval/generator/` | README and module entry points |
| Supabase sync | `python -m admin.sync.worker` | README and worker CLI |
| Admin panel build | `npm --prefix admin/panel run build` (`tsc -b && vite build`) | Panel package scripts |
| Tests | `pytest` at repository root; proxy test config in `proxy/pyproject.toml` | Root/proxy pytest config and test modules |

AST import analysis parsed all 92 tracked Python modules and followed local imports from the addon, gateway, evaluation/sync/tools entry points, and test modules. It reached 72 modules. The 20 unmarked modules are package `__init__.py` markers plus `proxy/fixtures/build_fixtures.py`, a fixture-maintenance command; they are retained. The scoped vulture run (`--min-confidence 100`, tracked Python files only) reported no findings. Dynamic import/model-loader/config/path and text-reference searches found no browser extension, separate LM judge implementation, Prompt Guard implementation, MiniLM/sentence-transformers path, CI/service/container setup, or additional removal candidate. The `DEBERTA_ONNX_DIR` value was inspected without printing secrets: the local root `.env` selects `deberta-v3-base-prompt-injection`; `eval/short_eval.py` and its tests also explicitly load the v2 directory. Both model trees are kept.

## Tracked File Classification

Sizes are bytes at inventory time. Evidence is intentionally concise: runtime = executable/imported server or admin code; tests = tests; docs/config = required docs or runtime/build configuration; fixture = replay fixture or its maintenance tool; package = Python package marker; candidate rationale is stated directly.

| Path | Size | Class | Evidence |
|---|---:|---|---|
| `.env.example` | 2190 | KEEP | docs/config: server environment template |
| `.gitignore` | 464 | KEEP | docs/config: protects local state and secrets |
| `INSTALL.md` | 9238 | KEEP | docs/config: setup guide; stale candidate references will be pruned |
| `README.md` | 13634 | KEEP | docs/config: architecture and run guide; stale candidate references will be pruned |
| `admin/__init__.py` | 0 | KEEP | package: admin package marker |
| `admin/panel/index.html` | 376 | KEEP | runtime: Vite entry document |
| `admin/panel/package-lock.json` | 62658 | KEEP | docs/config: locked panel dependencies |
| `admin/panel/package.json` | 547 | KEEP | docs/config: panel scripts/dependencies |
| `admin/panel/src/App.tsx` | 8035 | KEEP | runtime: panel root |
| `admin/panel/src/components/AuditLog.tsx` | 1977 | KEEP | runtime: audit UI |
| `admin/panel/src/components/BlockUserModal.tsx` | 4670 | KEEP | runtime: user block workflow |
| `admin/panel/src/components/BlockedUsers.tsx` | 2939 | KEEP | runtime: blocked-user view |
| `admin/panel/src/components/Login.tsx` | 2583 | KEEP | runtime: authentication view |
| `admin/panel/src/components/OnlineUsers.tsx` | 6125 | KEEP | runtime: online-user view |
| `admin/panel/src/components/RequestDetail.tsx` | 7253 | KEEP | runtime: request detail view |
| `admin/panel/src/components/RequestTable.tsx` | 19142 | KEEP | runtime: request feed |
| `admin/panel/src/components/UserPage.tsx` | 8260 | KEEP | runtime: user detail view |
| `admin/panel/src/hooks/useRequestFeed.ts` | 4564 | KEEP | runtime: request data hook |
| `admin/panel/src/lib/api.ts` | 11817 | KEEP | runtime: panel API client |
| `admin/panel/src/lib/format.ts` | 5832 | KEEP | runtime: panel formatting |
| `admin/panel/src/lib/supabase.ts` | 2377 | KEEP | runtime: Supabase client |
| `admin/panel/src/main.tsx` | 302 | KEEP | runtime: React bootstrap |
| `admin/panel/src/styles.css` | 10680 | KEEP | runtime: panel styles |
| `admin/panel/src/types.ts` | 3241 | KEEP | runtime: panel types |
| `admin/panel/tsconfig.json` | 579 | KEEP | docs/config: TypeScript build configuration |
| `admin/panel/tsconfig.tsbuildinfo` | 450 | REMOVE-CANDIDATE | Generated incremental-build cache; no runtime import and regenerated by panel build |
| `admin/panel/vite.config.ts` | 267 | KEEP | docs/config: Vite build configuration |
| `admin/supabase/__init__.py` | 0 | KEEP | package: Supabase package marker |
| `admin/supabase/apply_migrations.py` | 2849 | KEEP | runtime: migration entry point |
| `admin/supabase/migrations/0001_schema.sql` | 10927 | KEEP | runtime: database schema migration |
| `admin/supabase/migrations/0002_rls.sql` | 5513 | KEEP | runtime: row-level-security migration |
| `admin/supabase/migrations/0003_realtime.sql` | 3510 | KEEP | runtime: realtime migration |
| `admin/supabase/migrations/0004_sync.sql` | 4231 | KEEP | runtime: sync migration |
| `admin/supabase/migrations/0005_credit_compensation.sql` | 979 | KEEP | runtime: credit-compensation migration |
| `admin/supabase/seed.py` | 10829 | KEEP | runtime: admin/data seeding command |
| `admin/supabase/tests/__init__.py` | 0 | KEEP | package: test package marker |
| `admin/supabase/tests/test_schema_rls.py` | 7860 | KEEP | tests: schema/RLS tests |
| `admin/sync/__init__.py` | 0 | KEEP | package: sync package marker |
| `admin/sync/records.py` | 5262 | KEEP | runtime: sync record contract |
| `admin/sync/tests/__init__.py` | 0 | KEEP | package: test package marker |
| `admin/sync/tests/test_records.py` | 3965 | KEEP | tests: sync record tests |
| `admin/sync/tests/test_worker.py` | 13645 | KEEP | tests: sync worker tests |
| `admin/sync/worker.py` | 30835 | KEEP | runtime: required sync worker entry point |
| `config/users.yaml` | 50 | KEEP | docs/config: user/IP policy configuration |
| `data/audit/.gitkeep` | 0 | KEEP | docs/config: preserves audit directory; data is untracked |
| `eval/__init__.py` | 0 | KEEP | package: evaluation package marker |
| `eval/generator/__init__.py` | 717 | KEEP | runtime: generator package interface |
| `eval/generator/files.py` | 17676 | KEEP | runtime: synthetic-file evaluation generator |
| `eval/generator/short_prompts.py` | 8742 | KEEP | runtime: short-prompt corpus generator |
| `eval/loaders/base.py` | 3534 | KEEP | runtime: dataset loader contract |
| `eval/loaders/public.py` | 19286 | KEEP | runtime: public dataset loaders |
| `eval/runner.py` | 17539 | KEEP | runtime: evaluation runner |
| `eval/short_eval.py` | 15696 | KEEP | runtime: short-prompt eval; loads both model variants |
| `eval/stub_gateway.py` | 9122 | KEEP | runtime: evaluation stub gateway |
| `eval/tests/__init__.py` | 60 | KEEP | package: test package marker |
| `eval/tests/test_generator.py` | 3834 | KEEP | tests: generator tests |
| `eval/tests/test_loaders.py` | 2431 | KEEP | tests: loader tests |
| `eval/tests/test_runner.py` | 2854 | KEEP | tests: runner tests |
| `eval/tests/test_short_prompts.py` | 3723 | KEEP | tests: short-prompt tests, including v1/v2 paths |
| `gateway/__init__.py` | 0 | KEEP | package: gateway package marker |
| `gateway/app.py` | 23814 | KEEP | runtime: FastAPI gateway entry point |
| `gateway/audit.py` | 7349 | KEEP | runtime: gateway audit writer |
| `gateway/deberta.py` | 12118 | KEEP | runtime: shared Tier 1/2 ONNX classifier |
| `gateway/extract/__init__.py` | 39 | KEEP | package: extractor interface |
| `gateway/extract/extractor.py` | 14411 | KEEP | runtime: document/text extraction |
| `gateway/extract/normalizer.py` | 4909 | KEEP | runtime: extraction normalization |
| `gateway/models/__init__.py` | 23 | KEEP | package: gateway model interface |
| `gateway/models/schemas.py` | 2459 | KEEP | runtime: API schema types |
| `gateway/output_rail.py` | 1559 | KEEP | runtime: output policy rail |
| `gateway/policy.py` | 17644 | KEEP | runtime: policy engine |
| `gateway/tests/test_extract_and_tiers.py` | 8924 | KEEP | tests: extraction and tier tests |
| `gateway/tests/test_gateway_api.py` | 17081 | KEEP | tests: gateway API tests |
| `gateway/tests/test_short_prompt_safety.py` | 12715 | KEEP | tests: short-prompt safety tests |
| `gateway/tier0.py` | 2670 | KEEP | runtime: Tier 0 regex checks |
| `gateway/tier1.py` | 2417 | KEEP | runtime: Tier 1 DeBERTa pass |
| `gateway/tier2.py` | 15140 | KEEP | runtime: same-model Tier 2 recheck |
| `proxy/.gitignore` | 125 | KEEP | docs/config: proxy-local generated-file exclusions |
| `proxy/__init__.py` | 65 | KEEP | package: proxy package marker |
| `proxy/adapters/__init__.py` | 210 | KEEP | runtime: adapter interface/registry |
| `proxy/adapters/api.py` | 20993 | KEEP | runtime: LLM API adapter |
| `proxy/adapters/base.py` | 9694 | KEEP | runtime: site-adapter interface |
| `proxy/adapters/chatgpt.py` | 22570 | KEEP | runtime: ChatGPT adapter |
| `proxy/adapters/claude.py` | 11826 | KEEP | runtime: Claude adapter |
| `proxy/adapters/deepseek.py` | 11858 | KEEP | runtime: DeepSeek adapter |
| `proxy/adapters/gemini.py` | 16600 | KEEP | runtime: Gemini adapter |
| `proxy/adapters/kimi.py` | 18099 | KEEP | runtime: Kimi adapter |
| `proxy/adapters/registry.py` | 1564 | KEEP | runtime: adapter dispatch registry |
| `proxy/addon.py` | 52283 | KEEP | runtime: required mitmdump addon |
| `proxy/blocklist.py` | 1517 | KEEP | runtime: proxy blocklist integration |
| `proxy/body.py` | 6980 | KEEP | runtime: proxy body handling |
| `proxy/config.py` | 6390 | KEEP | runtime: proxy configuration |
| `proxy/config/allowlist.yaml` | 655 | KEEP | docs/config: allowed-site configuration |
| `proxy/fixtures/api.har` | 8798 | KEEP | fixture: replay test data |
| `proxy/fixtures/api.mitm` | 9343 | KEEP | fixture: replay test data |
| `proxy/fixtures/build_fixtures.py` | 10522 | KEEP | fixture: maintenance utility, not a runtime import |
| `proxy/fixtures/chatgpt.har` | 3986 | KEEP | fixture: replay test data |
| `proxy/fixtures/chatgpt.mitm` | 4089 | KEEP | fixture: replay test data |
| `proxy/fixtures/claude.har` | 3663 | KEEP | fixture: replay test data |
| `proxy/fixtures/claude.mitm` | 3810 | KEEP | fixture: replay test data |
| `proxy/fixtures/gemini.har` | 3854 | KEEP | fixture: replay test data |
| `proxy/fixtures/gemini.mitm` | 3992 | KEEP | fixture: replay test data |
| `proxy/fixtures/manifest.json` | 1451 | KEEP | fixture: replay labels/manifest |
| `proxy/gateway_client.py` | 5916 | KEEP | runtime: proxy-to-gateway client |
| `proxy/models.py` | 17500 | KEEP | runtime: proxy request/response contracts |
| `proxy/pyproject.toml` | 524 | KEEP | docs/config: proxy dependencies and tests |
| `proxy/replay.py` | 8295 | KEEP | runtime: replay runner |
| `proxy/setup/apply_nftables.sh` | 552 | REMOVE-CANDIDATE | Linux transparent-routing setup; no server runtime import |
| `proxy/setup/generate_ca.sh` | 1412 | REMOVE-CANDIDATE | Bash CA helper; docs-only reference, not Windows runtime |
| `proxy/setup/nftables.conf` | 1002 | REMOVE-CANDIDATE | Linux firewall/redirect rules; no server runtime reference |
| `proxy/setup/proxy.pac` | 509 | REMOVE-CANDIDATE | Client-side PAC routing; no server runtime reference |
| `proxy/setup/system_proxy.sh` | 915 | REMOVE-CANDIDATE | Unix shell proxy helper; no server runtime reference |
| `proxy/state.py` | 12213 | KEEP | runtime: proxy conversation/file state |
| `proxy/stubs/__init__.py` | 71 | KEEP | package: stubs package marker |
| `proxy/stubs/blocklist_stub.py` | 3224 | KEEP | runtime: isolated proxy test stub |
| `proxy/stubs/stub_gateway.py` | 13541 | KEEP | runtime: isolated proxy test stub |
| `proxy/tests/__init__.py` | 47 | KEEP | package: test package marker |
| `proxy/tests/helpers.py` | 4751 | KEEP | tests: shared test builders |
| `proxy/tests/test_addon_stage1.py` | 14821 | KEEP | tests: addon behavior |
| `proxy/tests/test_chatgpt.py` | 15674 | KEEP | tests: ChatGPT/replay behavior |
| `proxy/tests/test_claude.py` | 3612 | KEEP | tests: Claude adapter |
| `proxy/tests/test_contracts_and_api.py` | 11617 | KEEP | tests: adapter/API contracts |
| `proxy/tests/test_deepseek_and_kimi.py` | 7597 | KEEP | tests: DeepSeek/Kimi adapters |
| `proxy/tests/test_gemini.py` | 9314 | KEEP | tests: Gemini adapter |
| `proxy/tests/test_state_and_blocklist.py` | 7457 | KEEP | tests: state/blocklist |
| `pyproject.toml` | 368 | KEEP | docs/config: root dependencies and pytest |
| `shared/__init__.py` | 504 | KEEP | package: shared package exports |
| `shared/audit_chain.py` | 9810 | KEEP | runtime: hash-chained audit implementation |
| `shared/block_reply.py` | 8502 | KEEP | runtime: shared block response contract |
| `shared/blocklist_client.py` | 19896 | KEEP | runtime: shared blocklist client |
| `shared/env.py` | 2028 | KEEP | runtime: environment/config loading |
| `shared/supabase_rest.py` | 4573 | KEEP | runtime: Supabase REST client |
| `shared/tests/__init__.py` | 0 | KEEP | package: test package marker |
| `shared/tests/test_audit_chain.py` | 6129 | KEEP | tests: audit chain |
| `shared/tests/test_blocklist_client.py` | 14090 | KEEP | tests: blocklist client |
| `shared/tests/test_env.py` | 1906 | KEEP | tests: environment loader |
| `tools/__init__.py` | 0 | KEEP | package: tools package marker |
| `tools/gen_events.py` | 18046 | KEEP | runtime: synthetic event utility |
| `tools/reverse_bad_credit.py` | 17113 | KEEP | runtime: admin credit-reversal utility |
| `tools/tests/__init__.py` | 0 | KEEP | package: test package marker |
| `tools/tests/test_gen_events.py` | 5227 | KEEP | tests: event utility |
| `tools/tests/test_reverse_bad_credit.py` | 7581 | KEEP | tests: credit-reversal utility |
| `tools/tests/test_verify_chain.py` | 4299 | KEEP | tests: chain verification |
| `tools/verify_chain.py` | 10817 | KEEP | runtime: audit-chain verification utility |

## Local and Ignored Artifacts

These paths are not part of the tracked-file table and were not staged. Protected material is listed by path/size only; contents and credentials were not read or printed.

| Path | Size / status | Class | Evidence |
|---|---:|---|---|
| `.env` | 2353 bytes, ignored/untracked | UNSURE | Local credentials/runtime configuration; never stage, move, or expose. |
| `proxy/certs/mitmproxy-ca-key.pem` | 3272 bytes, ignored/untracked | UNSURE | CA private key; preserve and review locally. |
| `proxy/certs/mitmproxy-ca.pem` | 5321 bytes, ignored/untracked | UNSURE | Local CA material; preserve. |
| `proxy/certs/mitmproxy-ca-cert.pem` | 2049 bytes, ignored/untracked | UNSURE | Local CA certificate; preserve. |
| `proxy/certs/mitmproxy-dhparam.pem` | 770 bytes, ignored/untracked | UNSURE | Local proxy cryptographic material; preserve. |
| `data/audit/events.jsonl` | 391509 bytes, ignored/untracked | UNSURE | Audit/user data; preserve and review under retention policy. |
| `models/deberta-v3-base-prompt-injection/` | 749684254 bytes total | KEEP | Loaded by default and selected by local model config. |
| `models/deberta-v3-base-prompt-injection-v2/` | 749684051 bytes total | KEEP | Explicitly loaded by evaluation code/tests. |
| `.venv/`, `proxy/.venv/`, `admin/panel/node_modules/`, `.pytest_cache/`, `.kilo/`, `.vscode/` | ignored or untracked local trees | UNSURE | Generated/local working data; not moved via `git mv`. `.vscode/settings.json` is untracked and untouched. |
| `requirements*.txt` | absent | UNSURE | No old requirements file exists to rename; dependencies live in the root/proxy `pyproject.toml` and panel manifests. |

## Phase A Disposition

Six tracked `REMOVE-CANDIDATE` paths are proposed for quarantine. No behavior/code logic changes are proposed. Documentation references to those paths will be removed only after the quarantine commit. Dependency pruning is pending verification of an appropriate baseline package freeze; no dependency file will be renamed unless an existing file is found.

## Baseline Validation (Before Quarantine)

| Check | Result |
|---|---|
| Full Python test suite | PASS: 154 passed, 10 skipped (Supabase DB tests require external `PIG_TEST_DSN`). A first attempt using the configured Windows interpreter failed during collection because the environment lacked project dependencies; the needed dependencies were installed into that environment, then this result was obtained. No packages were uninstalled. |
| Gateway start and health | PASS: Uvicorn started on `127.0.0.1:8787`; `GET /health` returned `status=ok` with HTTP 200. The server was stopped after this check. |
| mitmdump addon import | PASS: `import proxy.addon` completed. |
| Replay smoke | PASS: 22 flows across 8 fixture files; matched 22, parsed 22/22, synthetic-valid 12/12, upload-error-valid 10/10. |
| Panel TypeScript compile | PASS: `tsc -b` completed when run from `admin/panel`. |
| Panel production build | BLOCKED by local environment: Vite/Rollup cannot load `@rollup/rollup-win32-x64-msvc`; the existing `node_modules` tree contains Linux Rollup packages. `npm run build` also cannot resolve Unix `.bin` shims on Windows. No lockfile or dependency manifest was changed. |
| `/scan` smoke request | Not sent; replay already supplied the requested smoke flow, and `/scan` would append to the protected local audit log. |

The repository's `.venv` and `proxy/.venv` are Linux environments (`/usr/bin/python`) and cannot be invoked natively by this Windows PowerShell session. Baseline commands used the configured Windows Python and existing Node installation. The local package environment was extended with missing declared/test packages only; nothing was removed.

## Phase B Changes

### Quarantine

Quarantine commit: `986ed39` (`Quarantine non-server deployment files`). Six files moved with `git mv` while retaining their original relative paths under `_attic/`:

| Original path | Quarantined path | Bytes |
|---|---|---:|
| `proxy/setup/apply_nftables.sh` | `_attic/proxy/setup/apply_nftables.sh` | 552 |
| `proxy/setup/generate_ca.sh` | `_attic/proxy/setup/generate_ca.sh` | 1412 |
| `proxy/setup/nftables.conf` | `_attic/proxy/setup/nftables.conf` | 1002 |
| `proxy/setup/proxy.pac` | `_attic/proxy/setup/proxy.pac` | 509 |
| `proxy/setup/system_proxy.sh` | `_attic/proxy/setup/system_proxy.sh` | 915 |
| `admin/panel/tsconfig.tsbuildinfo` | `_attic/admin/panel/tsconfig.tsbuildinfo` | 450 |

Total moved: 6 files, 4840 bytes (about 0.005 MB). `_attic/` has not been deleted. The tracked build-info file changed when the baseline TypeScript build refreshed it; the refreshed cache is retained in `_attic/` and is not used by the build configuration.

### Documentation and Config Reference Edits

No runtime imports or behavior/configuration keys required removal. Documentation references were removed because they pointed to quarantined files:

| File | Edit |
|---|---|
| `README.md` | Removed the `proxy/setup/` architecture bullet and the Linux CA/PAC/system-proxy/nftables setup section; removed nftables verification claims; renumbered remaining sections. |
| `INSTALL.md` | Removed OpenSSL/nftables prerequisites and CA/PAC/system-proxy/nftables setup instructions; removed the tracked `tsconfig.tsbuildinfo` cleanup command; renumbered remaining sections and clarified local ignore scope. |

### Dependencies

- Added `requirements-server.txt` with 24 pinned packages required by runtime imports, gateway/proxy launch, model download, evaluation, or tests. Pins came from the selected Python environment after the baseline checks. Optional runtime paths are represented (`psycopg`, `websockets`, `zstandard`, OCR/image and dataset libraries); `reportlab` is included for evaluation/test PDF generation, and `huggingface_hub` provides the documented model-download CLI.
- No dependency was removed from `pyproject.toml`, `proxy/pyproject.toml`, or `admin/panel/package.json`: graph/source checks showed the declared runtime and frontend packages are used, while this copy contains no prior `requirements*.txt` file. Therefore there was no old requirements file to rename to `requirements.pre-cleanup.txt`. Dependencies removed: none.
- No package was uninstalled. The analysis environment was supplemented with missing packages to enable the full baseline suite; this did not alter a dependency manifest.

### Baseline vs. After

| Check | Baseline | After quarantine | Comparison |
|---|---|---|---|
| Full Python test suite | 154 passed, 10 skipped | 154 passed, 10 skipped | Match |
| Gateway start and `GET /health` | Started at `127.0.0.1:8787`; `status=ok`, HTTP 200 | Started at `127.0.0.1:8787`; `status=ok`, HTTP 200 | Match |
| mitmdump addon import | `import proxy.addon`: OK | `import proxy.addon`: OK | Match |
| Replay smoke | 22/22 matched and parsed; synthetic 12/12; upload errors 10/10 | 22/22 matched and parsed; synthetic 12/12; upload errors 10/10 | Match |
| Panel TypeScript compile | Pass | Pass (`tsc -b --noEmit`) | Match |
| Panel production build | Blocked: missing Windows Rollup optional package in existing Linux `node_modules` | Same block: missing `@rollup/rollup-win32-x64-msvc` | Same environment limitation |

No functional regressions appeared in the available checks. The panel production bundle could not be compared because the baseline environment already lacks the Windows Rollup binary. The TypeScript check refreshed the quarantined `tsconfig.tsbuildinfo` with case-normalized source paths on Windows; that generated artifact remains in `_attic/`. `git diff --check` reports one non-functional trailing blank line at the end of `INSTALL.md`.

## Remaining Review Items

- `UNSURE`: untracked `.env`, proxy CA key/certificate/DH parameters, local audit JSONL, ignored virtual environments, generated panel `node_modules`, `.pytest_cache`, nested `.kilo` worktree, and untracked `.vscode/settings.json`. They were not read for secrets, staged, moved, or deleted. Review retention and local editor/worktree ownership separately.
- Model weights/tokenizers are large but required: both DeBERTa directories total approximately 1.50 GB and remain in place.
- There were no browser extension, Llama/Qwen/Ollama judge, Prompt Guard/MiniLM, Linux service/unit, CI, or Docker files in the tracked tree to quarantine.
