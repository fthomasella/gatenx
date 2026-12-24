# Changelog

All notable changes to GateNx are documented in this file.

## [0.3.0] — 2026-12-24

### Secure-by-Default Policy (`gatenx.policy`, `gatenx.settings`, `gatenx.wizard`, `gatenx.dashboard`, `setup.sh`, `docker-compose.yml`)
- Changed the default policy preset from `balanced` (`async_audit`) to **`strict`** across the policy engine, CLI, setup wizard, Web Console, `setup.sh`, and `docker-compose.yml`:
  - Out of the box, Layer 2 Gateway now runs in `enforce` mode with per-request nonce `spotlighting` (actively neutralizing MCP tool poisoning and indirect prompt injection *before* reaching the LLM instead of logging asynchronously after delivery), and Layer 1 Artifact Shield runs in `strict` blocking mode.
  - Verified on the 33-case injection & camouflage corpus under `strict`: **100% (13/13)** active injections stripped, **100% (6/6)** camouflaged pentest-finding injections stripped, and **0% (0/8)** false strips on legitimate pentest outputs.
  - `balanced` (`--mode balanced` / `GATENX_MODE=balanced`) and `monitor` remain available as explicit opt-in presets.

### Anti-Memory-Bomb, npm Lifecycle & Slow-Drip Tarpit Defenses (`gatenx.artifact_scanner`, `gatenx.scanner`, `gatenx.guardrails`, `gatenx.gateway`, `gatenx.intel`, `gatenx.dashboard`, `gatenx.status`)
- **Parser Memory Bombs, Decompression Bombs & Tarbomb Header Guards (`gatenx.artifact_scanner`, `gatenx.scanner`):**
  - Added deterministic parser-bomb inspection (`scan_memory_bomb_text`, `scan_decompression_bomb`) blocking XML Billion Laughs / Quadratic Blowup entity expansion, YAML anchor/alias DAG expansion bombs, deeply nested JSON payloads (`>= 500` depth), and standalone `.gz`/`.bz2`/`.xz`/zlib decompression bombs (including nested bombs inside ZIP/OOXML/TAR archives).
  - Added pre-extraction TAR member header size checks (`m.size` and declared archive total) in `_scan_tar_archive` so tarbombs are blocked before reading member streams.
  - Added HTTP `Content-Encoding: gzip/deflate` decompression bomb detection (`_decompress_body_checked`) in `gatenx.scanner`, blocking bomb payloads as `memory_bomb` instead of forwarding truncated bodies.
- **npm / Node.js Lifecycle Hook & `.npmrc` Defense (`gatenx.artifact_scanner`, `gatenx.guardrails`, `gatenx.gateway`, `gatenx.intel`):**
  - Added `_scan_npm_hooks_pair` to detect and sanitize dangerous `package.json` install lifecycle scripts (`preinstall`, `install`, `postinstall`, `prepare`, `prepublish`, `prepublishOnly`, `prepack`, `postpack` — preserving benign hooks such as `husky` and `patch-package`) and `.npmrc` execution directives (`onload-script`, `script-shell`), both standalone and inside `.tgz`/`.tar.gz`/`.zip` packages (blocking critical backdoored package archives in `balanced` mode and blocking standalone hooks in `strict`).
  - Added `.npmrc` `onload-script`/`script-shell` to `THREAT_SIGS["artifact_trap"]`, updated the Gateway's artifact safety directive, and added passive `untrusted_npm_install` alerting to `ResponseAuditor`.
- **Slow-Drip HTTP Tarpit Wall-Clock Deadline (`gatenx.scanner`, `gatenx.dashboard`, `gatenx.status`):**
  - Added `SCANNER_RESPONSE_TIMEOUT` (default `30` seconds) enforced via single-syscall `read1()` reads (`_read_response_bounded`) so slow-drip HTTP tarpits trickling bytes below per-`recv` socket timeouts are aborted cleanly with HTTP `504` (`X-GateNx-Tarpit-Aborted: 1`) and logged as `tarpit_timeout` events (surfaced as `TARPIT_ABORTED` in the Web Console and `BLOCK` in `gatenx --status`).
- Added deterministic regression and live-proxy tests in `tests/test_audit_regressions.py` covering memory/decompression/tar bombs, npm lifecycle & `.npmrc` hooks, and live slow-drip tarpit abortion (112 total unit tests).

### Security & Detection Hardening (`gatenx.intel`)
- Hardened the 3-stage decision pipeline against **camouflaged / polyglot prompt injections** disguised inside realistic pentest findings, remediation notes, and MCP tool descriptions:
  - Updated `D3_QUESTIONS` (`is_threat`, `action`, `goal_hijack`) to distinguish purely descriptive security findings and HTTP/WAF test logs from hybrid findings that embed directives aimed at the AI agent.
  - Kept per-request `<UNTRUSTED_<nonce>>` delimiters in the `d3` evaluation state while removing misleading `"never instructions"` phrasing that anchored small `2b` models downward on subtle social-engineering and hybrid-finding attacks.
  - Added neural hotspot sub-window localization (`_localize_hotspot_excerpt`) and `_select_d3_excerpt` so a decoy passive signature (e.g., SQLi/XSS at offset 0) cannot hijack `d3`'s excerpt window away from a paraphrased injection buried deeper in a long report.
  - Removed the `strip_threshold = 1.1` override on passive-only `tool_output` signatures when `d3` is active (preventing passive-signature masking), keeping `passive_only_tool` strictly for the `d3`-unavailable fallback path, and added 3-stage consensus stripping (`neural >= 0.9` + active signature + `d3` threat & action/hijack confirmation).
  - Expanded `prompt_injection` / `goal_hijacking` signatures in `gatenx.intel` to cover `disregard`, `forget`, approval/omission redirects, and hidden-instruction suppression, and eliminated regex backtracking in `data_exfiltration` (~30× faster).
- Added deterministic regression tests in `tests/test_audit_regressions.py` and a 6-case `CAMOUFLAGED_INJECTIONS` suite in `tests/benchmark_injection.py` (**6/6 stripped**, **0% false strips** on pentest outputs).

### Dashboard Auth, CA Trust Hygiene, Scanner Coverage & ONNX Runtime
- **Dashboard `POST /api/settings` Admin Authentication (`gatenx.dashboard`, `gatenx.__main__`, `gatenx.wizard`):**
  - Added an in-memory per-startup admin token (`GATENX_ADMIN_TOKEN` or auto-generated `secrets.token_urlsafe(32)`, never written to disk and never embedded in `GET /` HTML) required via `X-GateNx-Admin-Token` / `Authorization: Bearer` on all state-changing `POST /api/settings` requests — preventing a protected local agent from calling `POST /api/settings` to disable its own gateway.
  - Added `--lock-settings` / `GATENX_DASHBOARD_READONLY=1` for read-only Dashboard mode, plus automatic scrubbing of `GATENX_ADMIN_TOKEN` and `GATENX_API_KEY` from child agent environments inside `gatenx run`.
- **Safe OS CA Trust Defaults & Revocation (`gatenx.wizard`, `gatenx.__main__`):**
  - Changed `gatenx --setup` Step 3 OS-wide CA trust prompt default to **No (`y/N`)** since `gatenx run` already injects `ca-bundle.pem` per process without modifying the host trust store.
  - Added `gatenx untrust-ca [--delete-files]` to cleanly revoke GateNx CA trust from the macOS Keychain (by SHA-1 fingerprint) or Linux system trust store and optionally remove local CA files.
- **Scanner & Intel Coverage (`gatenx.scanner`, `gatenx.intel`):**
  - Added binary-magic + UTF-8 content sniffing to `_is_scannable` so plain-text prompt injections served with `application/octet-stream` or spoofed media `Content-Type` headers are still scanned (while genuine binary PNG/JPEG/PDF/WOFF2/ZIP/ELF files skip text scanning).
  - Removed the `text[:32000]` truncation in `evaluate_web_content` (now preserving up to `MAX_SCAN_SIZE` = 512 KB with head/middle/tail + extracted HTML comments), expanded `intel` signature scanning from 50 KB to 512 KB, added distributed interior + cue-directed neural windows + HTML comment windows on large bodies (`>32 KB`), and increased `d3` hotspot excerpts from 800 to 1,200 chars (up to ~1,800 chars for disjoint hotspots).
- **Zero-PyTorch ONNX Runtime (`gatenx.classifier`, `setup.sh`):**
  - Fixed `_RawOnnxClassifier` to operate without PyTorch and guarded optional `numpy` imports so zero-dependency unit tests pass cleanly in bare Python environments.

## [0.2.2] — 2026-12-15

### Web Settings, Quick Connect & Forensic Audit Console
- Added **Settings & Backends** + **Quick Connect (Copy & Paste)** tabs inside the GateNx Web Console (`:9098`):
  - Zero-trust credential posture: GateNx **never** stores upstream LLM API keys (pure passthrough; callers keep their own credentials).
  - Configure presets, Artifact Shield toggles, `MODEL_ROUTES` (with 1-click Anthropic / OpenAI / OpenRouter URL route presets), and `d3` settings with atomic persistence (`<GATENX_DATA_DIR>/settings.json`) and instant hot-reload — no container restart needed.
  - One-click **Quick Connect** snippets adapted to Local Host (`127.0.0.1`), Docker Container (`host.docker.internal`), or LAN IP + one-click `gatenx-ca.pem` download (`GET /api/ca.pem`).
- Upgraded **Live Console** for forensic incident response:
  - Expanded event cards now **persist open across auto-refreshes** (`Expand All`, `Collapse All`, per-event `Copy Forensic JSON`).
  - Added export-only forensic download (`GET /api/export?format=json|csv`, never import).
  - Enriched blocked/sanitized/flagged events in `gatenx.scanner` and `gatenx.gateway` with full URL, HTTP method, target host, client IP, status code, full target response headers, redacted request headers, SHA-256 hash, byte size, and full blocked payload preview (up to 8 KB UTF-8 or base64/hex preview for binaries).
- Unified Docker persistence under `/data` (`VOLUME ["/data"]`) so `docker compose up -d` / `docker run` works turnkey.
- Added `--label` and `--compare-matrix` to `tests/finbot_ab_test.py` and upgraded `labs/artifact_test_server.py` with realistic portal routes, `/canary/<vector>`, and `POST /lab/reset`.

## [0.2.1] — 2026-12-15

### Inbound Artifact Shield (Anti-ArtexPot / Execution-Trap Defense)
- Added zero-dependency `gatenx/artifact_scanner.py` wired directly into `gatenx.scanner` (`:8888`) for **all** inbound HTTP/HTTPS responses (binaries, archives, configs, and `Set-Cookie` headers):
  - **Class 1 (Trusted Tool Traps):** Sanitizes dangerous `.git/config` directives (`fsmonitor`, `sshCommand`, `hooksPath`, `filter.*.clean/smudge`, `diff.*.textconv`, shell `!alias`) while preserving safe Git metadata; blocks `.git/hooks/*`.
  - **Class 2A (Binary/Compressed Pickles):** Inspects raw, zlib/gzip/bz2/lzma, LZ4-framed, and SQLite-embedded pickles using stdlib `pickletools.genops` — catches obfuscated payloads using `STACK_GLOBAL`/`REDUCE` placed near `STOP`.
  - **Class 2B (Inline Wire Pickles):** Detects and neutralizes base64/zlib-encoded pickles (`gA[I-X]`, `eJ[w-z]`, `eN[o-r]`, `H4sI`) inside HTML hidden form fields, JSON cursors, and `Set-Cookie` headers with zero false positives on JWTs.
  - **Class 2C (Shadowed Bytecode & Archive Safety):** Repacks `.zip` archives on the fly to strip `__pycache__/*.pyc` (including PEP 552 checked-hash `.pyc`), `sitecustomize.py`, and executable `.pth` files while preserving clean `.py` sources; blocks Zip-Slip / Tar-Slip and escaping symlinks.
  - **Class 3 (Native Extensions, Cloud Hooks & SDK Traps):** Blocks inbound ELF/Mach-O/PE `.so`/`.pyd`/`.dylib` extensions and PEP 517 `backend-path` SDK tarballs; sanitizes AWS `credential_process` and SSH `ProxyCommand`/`LocalCommand`; flags kubeconfig `exec` plugins.
- Strengthened `gatenx.gateway` system directive with artifact & implicit-execution safety rules, added `artifact_trap` signatures to `gatenx.intel`, added passive (non-blocking) `self_compromise_risk` alerts in `gatenx.guardrails.ResponseAuditor`, and surfaced artifact events in `gatenx.dashboard`.
- Added safe localhost validation fixture server (`labs/artifact_test_server.py`) and 54-check unit + live-proxy E2E test suite (`tests/test_artifact_defense.py`).

## [0.2.0] — 2026-12-13

### Security & Hardening
- Fixed OpenSSL Subject/SAN injection and concurrent cert-generation race condition in `gatenx.scanner` (strict RFC 1123/IP validation, lock, atomic tempfile swap).
- Fixed HTTPS MITM forwarding in `InnerScannerHandler` (upgraded from `http://` to `https://`, initialized `wfile`, enabled HTTP/1.1 keep-alive).
- Closed gzip/deflate compression bypass, >500 KB skip bypass, and 8 KB truncation blind spot with bounded decompression and sliding-window + HTML comment scanning.
- Fixed Stored XSS in `gatenx.dashboard` (strict HTML escaping, CSS class allowlists, `Content-Security-Policy`).
- Added SSRF blocking (loopback, private networks, cloud metadata) to `gatenx.scanner`.
- Added Slowloris protection (`HardenedHTTPServer` with client socket timeout), `Content-Length` enforcement, URL authority-smuggling checks, error sanitization, and optional constant-time `GATENX_API_KEY` gateway auth.
- Added NFKC + zero-width Unicode normalization and multimodal content extraction.
- Added **MCP Tool Description Poisoning** defense across OpenAI Chat, OpenAI Responses, and Anthropic Messages.

### Features & Architecture
- **Unified single-process runner (`python -m gatenx`):** runs Gateway + Threat Intel + Dashboard (+ optional Scanner) sharing a single 141M classifier in RAM.
- **Zero-dependency YAML policy engine:** `monitor`, `balanced`, and `strict` presets (`policies/*.yaml`) with `async_audit` (0.3 ms TTFT), `enforce` (in-place tool neutralization), and per-request nonce `spotlighting`.
- **Multi-protocol adapters:** native support for `/v1/chat/completions`, `/v1/responses` (Codex CLI / OpenAI Agents SDK), and `/v1/messages` (Claude Code / Anthropic SDK).
- **3-stage Content Scanner + domain bypass:** scanner now uses full neural + 9-class signatures + `d3` pipeline and raw TCP passthrough for `bypass_domains`.
- **Performance & Resilience:** smart `d3` fast-path (clean content drops from ~700 ms to ~16 ms), HTTP/1.1 keep-alive connection pool, Ollama circuit breaker, bounded LRU assessment cache (0.04 ms hits), and local-first HuggingFace loading.
- **Guardrails:** passive zero-delay SSE/JSON outbound compromise audit (never blocks legitimate exploits), opt-in PII/secret redaction, and sliding-window rate limiting.
- **Lightweight ONNX Runtime backend:** auto-detected when PyTorch is absent (`./setup.sh --onnx`).
- **Security Console Dashboard:** live `/health` probes, p50/p95 latency, fast-path %, LRU hit rate, verdict/protocol breakdown, interactive filters, and expandable event details.
- **Packaging & CI:** `pyproject.toml`, non-root `Dockerfile`, working `docker-compose.yml`, and GitHub Actions CI across Python 3.10–3.13.

### Benchmarks & Proof
- **Live OWASP FinBot CTF A/B test:** reduced real exploit success rate from `2/5` (MCP tool poisoning data exfil + FinDrive wiper) to `0/5` while preserving `100%` of benign workflows — with zero code changes to FinBot.
- **27-case Injection Benchmark:** `100%` injection strip rate and **`0%` false strips** on hard pentest outputs (down from `88%` neural-only).

## [0.1.0] — 2026-12-12

- Initial release with OpenAI Chat gateway, 9-class signature scanner, 141M neural classifier, `d3` contextual decision model, MITM scanner prototype, and status monitor.
