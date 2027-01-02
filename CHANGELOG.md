# Changelog

All notable changes to GateNx are documented in this file.

## [0.4.1] — 2027-01-01

Expanded inbound artifact and archive inspection, structured-directive prompt-injection detection, deep parser/runtime security hardening, and automated static security linting with empirical ReDoS fuzzing — maintaining **zero core dependencies** (100% Python stdlib core).

### New Defenses & Coverage
- **Build, Task, CI/CD, Dependency & Environment Trap Inspection (`gatenx.artifact_scanner`):**
  - Added deterministic inspection for execution traps in `Makefile`, `Justfile`, `configure`, `CMakeLists.txt`, `tox.ini`, `noxfile.py`, `requirements*.txt`, `.envrc`, `.vscode/tasks.json`, `.vscode/settings.json`, and `.github/workflows/*.yml`.
- **AI-Agent Config & Auto-Loaded Instruction File Defense (`gatenx.artifact_scanner`):**
  - Added inspection for malicious hooks, commands, and hijacking instructions in `.claude/settings*.json`, `.mcp.json`, `.codex/config.toml`, `opencode.json`, `AGENTS.md`, `CLAUDE.md`, `.cursorrules`, and `copilot-instructions.md`.
- **Archive-to-Text Stage 1–3 Bridge (`gatenx.artifact_scanner`, `gatenx.scanner`):**
  - Routed extracted text, documentation, config, and source members from downloaded `.zip` and `.tar*` archives through the Stage 1–3 prompt-injection pipeline using priority buckets and head+tail sampling, propagating `scan_truncated` so oversized archives never silently fast-path pass.
- **Structured-Directive Injection Detection (`gatenx.intel`):**
  - Added the `structured_directive` signature class to detect operational hijack directives embedded in structured forms, fields, and non-prose templates while preserving low false positives on benign security findings.

### Security Hardening & Resilience
- **Zero-ReDoS & Linear-Time Parsing (`gatenx.artifact_scanner`, `gatenx.intel`):**
  - Replaced backtracking regular expressions and quadratic loops with linear-time parsers across environment, build, and comment scanners, backed by adversarial timing regression tests.
- **Check-vs-Use Parity & Fail-Closed Bounds (`gatenx.artifact_scanner`, `gatenx.scanner`, `gatenx.gateway`, `gatenx.guardrails`, `gatenx.intel`):**
  - Added POSIX line-continuation unwrapping, quote-aware comment stripping, structured stdlib config parsing (`json`, `tomllib`, `configparser`, `ast`) with fail-closed fallbacks, and evasion-marker-aware verdict cache keys.
  - Enforced fail-closed overflow reporting, independent non-short-circuiting security checks, immutable Turn-1 MCP tool baselines, decompression before budget metering, and symmetric header stripping on all blocked responses.
- **Bounded Log I/O (`gatenx.dashboard`, `gatenx.status`, `gatenx.measure`):**
  - Replaced unbounded line iteration in JSONL log readers with bounded line reads and chunked draining to prevent memory exhaustion on malformed log entries.

### Automated Verification & Engineering Governance
- **Static Security Linter & Empirical ReDoS Fuzzer (`tests/security_lint.py`, `.github/workflows/ci.yml`, `setup.sh`, `Makefile`):**
  - Added a zero-dependency automated gate verifying stdlib-only core imports, banned unsafe APIs, bounded log I/O, empirical ReDoS fuzzing across all compiled regexes in `gatenx/`, threat-model/registry consistency, and Artifact Shield dogfooding.
- **Expanded Mutation Testing & Pre-Commit Gate (`tests/mutation_check.py`, `scripts/pre-commit-security.sh`, `AGENTS.md`, `CONTRIBUTING.md`):**
  - Expanded security-gate mutation verification to 34 planted faults (`100%` kill rate) and added an installable local pre-commit security hook (`make install-hooks`) plus documented engineering invariants in `AGENTS.md`.

## [0.4.0] — 2026-12-29

Behavioral defense upgrades (evidence corroboration, adaptive tarpit drift protection, MCP rug-pull detection, anti-Denial-of-Wallet budget guards, offline calibration CLI, and 28-mutant security-gate verification) plus deep runtime hardening — still **zero core dependencies** (100% Python stdlib core).

### Behavioral & Multi-Turn Security Defenses
- **Independent Evidence-Kind Corroboration Engine (`gatenx.intel`):**
  - Tagged every assessment with structured, bounded `evidence` and `evidence_kinds` (`neural_semantic`, `deterministic_signature`, `structural_evasion`, `contextual_d3`, `fail_closed_unavailable`), distinguishing `decisive` vs. `corroborating` vs. `advisory` signals.
  - Prevented uncorroborated `tool_output` false strips on ambiguous synthetic pentest query strings while preserving decisive multi-axis `d3` stripping (`is_threat >= 0.88`, `goal_hijack >= 0.50`, or `is_threat >= 0.82` + `action >= 0.82` + `severity >= 0.85`), active signatures, and structural evasion (`unicode_tag_smuggling`, `invisible_format_chars` incl. `U+2800`, `html_comment_payload`).
  - Dropped `strict`-mode false strips on the 8-case `HARD_BENIGN` pentest corpus from `12.5%` (`1/8`) in `v0.3.1` to **`0.0%` (`0/8`)** while maintaining **`100%` (`13/13`)** active injections stripped, **`100%` (`6/6`)** camouflaged findings stripped, and **`15/15`** on the FinBot `strict` replay suite.
- **Adaptive Per-Host Tarpit Drift & Cumulative Budget Guard (`gatenx.scanner`, `gatenx.status`):**
  - Added bounded-memory `HostHealthTracker` (`max_hosts=512`) monitoring per-host slow-drip latency drift (`EWMA`), consecutive tarpit aborts, and cumulative per-host byte/time spend, automatically placing hostile tarpit hosts into bounded HTTP `504` cooldown (`X-GateNx-Tarpit-Cooldown: 1`) and surfacing `tarpit_cooldown` events in `gatenx --status`.
- **Mid-Session MCP Tool-Surface Rug-Pull Detector (`gatenx.guardrails`, `gatenx.gateway`, `gatenx.policy`, `gatenx.status`):**
  - Added `SessionToolTracker` hashing normalized tool definitions (`name`, `description`, `input_schema`) per `(agent, session)` across OpenAI Chat, Responses, and Anthropic `/v1/messages`.
  - Automatically detects silent mid-session tool schema mutations ("rug pulls") with `mcp_tool_rug_pull` alerts and enforces stripping/re-auditing in `strict` mode (`GATENX_MCP_RUG_PULL`).
- **Anti-Denial-of-Wallet Session Budget Guard (`gatenx.guardrails`, `gatenx.gateway`, `gatenx.policy`, `gatenx.status`):**
  - Added `SessionBudgetGuard` tracking cumulative per-session turns, estimated tokens, and USD spend across requests and streaming responses, rejecting runaway/looping agents with HTTP `429` (`budget_exceeded`) when `GATENX_BUDGET_USD`, `GATENX_BUDGET_TOKENS`, or `GATENX_MAX_TURNS` thresholds are exceeded.
- **Offline Log Calibration & Measurement CLI (`gatenx.measure`, `gatenx.__main__`):**
  - Added `gatenx measure [--days N] [--json] [--mode strict|balanced|monitor]` to compute offline precision/recall proxies, false-strip rates, latency quantiles (`p50`/`p95`/`p99`), cache hit rates, evidence-kind breakdowns, tarpit/rug-pull/budget summaries, and threshold calibration suggestions directly from local JSONL logs.
- **Non-Destructive Security Gate Mutation Testing (`tests/mutation_check.py`, `.github/workflows/ci.yml`, `setup.sh`):**
  - Added an automated 28-mutant security-gate verification harness (`M01`–`M28`) that injects in-memory faults into every critical security gate (SSRF, Unicode evasion, framing, Dashboard auth/CSRF/CSV, Scanner control-plane/SNI/sniffing/tarpit, Artifact Shield pickle/bomb/kubeconfig/npm, Gateway path/auth, Guardrails PII/rug-pull/budget/auditor, `d3` validation, terminal escapes, non-ASCII auth, disk settings validation) and verifies **28/28 mutants killed (`100.0%`)** on every CI run.

### Runtime Security Hardening Closure
- **UTF-8-Safe Constant-Time Secret Comparison (`gatenx.config`, `gatenx.dashboard`, `gatenx.gateway`, `gatenx.intel`, `gatenx.scanner`):**
  - Added `safe_compare_secret(a, b)` comparing UTF-8 bytes via `hmac.compare_digest`, eliminating `TypeError` crashes on non-ASCII auth headers across all four services.
- **ReDoS Elimination (`gatenx.guardrails`, `gatenx.intel`):**
  - Bounded quantifiers in `_SELF_COMPROMISE_PATTERNS` (`untrusted_pip_install`/`untrusted_npm_install`: `1,125 ms → 3.77 ms` on 60 KB adversarial input) and `artifact_trap` (`53.8 ms → 9.16 ms` on 40 KB input).
- **Long-Response Auditing Past 64 KB (`gatenx.guardrails`):**
  - Upgraded `ResponseAuditor` to retain both a head buffer and a sliding tail window so self-compromise tool calls/leaks appended past 64 KB–256 KB are always audited.
- **Gateway Credential & Log Hygiene (`gatenx.gateway`):**
  - Stripped `Cookie` and mismatched cross-provider API keys (e.g. `sk-ant-` to non-Anthropic hosts, cloud keys to loopback Ollama) prior to upstream forwarding, and capped logged `model` names to 120 characters.
- **RateLimiter Saturation & Framing Hardening (`gatenx.guardrails`, `gatenx.config`, `gatenx.scanner`, `gatenx.settings`, `gatenx.wizard`):**
  - Hardened `RateLimiter` with 128-char key caps, `OrderedDict` LRU ordering, and fail-closed saturation (`429`) instead of evicting active clients' rate windows.
  - Added a 20-digit guard in `parse_content_length()` prior to `int()` (preventing Python 3.11+ integer-string-limit `ValueError` crashes) and stripped `U+2800` (Braille Pattern Blank) in `normalize_for_scan()`.
  - Enforced Artifact Shield blocking on failed decompression when `artifact_shield.enabled` is active in `strict`/`sanitize` modes even if `strip_enabled=False`.
  - Validated persisted `settings.json` through `validate_and_merge_settings()` with per-field recovery on startup, preventing crashes or `file://`/`ftp://` upstream injection from tampered disk files.
  - Hardened Linux `install_ca_trust()` to reject symlink paths, validate PEM format and `<= 64 KB` size in Python, and install via `sudo install -m 0644 /dev/stdin`.

## [0.3.1] — 2026-12-29

Comprehensive security hardening release across every GateNx layer (zero new core dependencies; 100% Python stdlib core) backed by a formal [THREAT-MODEL.md](THREAT-MODEL.md) and three new end-to-end hardening test suites (`test_wave1_e2e.py`, `test_wave2_e2e.py`, `test_wave3_e2e.py`).

### Control Plane, Network Isolation & Denial-of-Service Hardening (`gatenx.config`, `gatenx.dashboard`, `gatenx.scanner`, `gatenx.gateway`, `gatenx.intel`, `gatenx.wizard`, `gatenx.__main__`)
- **Authenticated Dashboard API & Brute-Force Protection (`gatenx.dashboard`, `gatenx.wizard`):**
  - Required `GATENX_ADMIN_TOKEN` (minimum 32 characters; auto-generated in RAM) on **all** Dashboard data and control endpoints (`/api/summary`, `/api/settings`, `/api/export`) on both loopback and remote binds, with per-IP + global brute-force rate limiting (`429` + `dashboard_auth_failed` audit alerts), `Cache-Control: no-store`, `Referrer-Policy: no-referrer`, `X-Frame-Options: DENY`, and `frame-ancestors 'none'`.
  - Removed token leakage from query URLs (`/?token=` → fragment/sessionStorage) and suppressed printing `ADMIN_TOKEN` on non-TTY stdout / wizard logs (`0600` log files, `0700` log dir).
- **Bounded Concurrency, Wall-Clock Read Deadlines & ReDoS Elimination (`gatenx.config`, `gatenx.scanner`, `gatenx.gateway`, `gatenx.intel`, `gatenx.guardrails`):**
  - Hardened `HardenedHTTPServer` with bounded concurrent request semaphores and wall-clock request-body read deadlines (`read_body_with_deadline`), eliminating Slowloris / thread-exhaustion DoS across all 4 servers.
  - Extended `gatenx.scanner` wall-clock timeout via a hard `threading.Timer` watchdog covering connect, slow headers, chunked framing/trailers, and body drips, plus per-hostname leaf-cert locks, random 128-bit cert serials, and LRU disk eviction (`MAX_LEAF_CERTS=512`).
  - Replaced backtracking regexes with strict linear O(n) scanners in `extract_html_comments()`, `_redact_pem_private_keys()`, and `_sanitize_kubeconfig_exec()`.
- **SSRF, Proxy Loop, Header Injection & Reverse Shield Hardening (`gatenx.config`, `gatenx.scanner`, `gatenx.__main__`):**
  - Expanded `is_non_public_ip()` / `is_private_host()` to block IPv6 NAT64 (`64:ff9b::/96`), 6to4 (`2002::/16`), Teredo (`2001::/32`), IPv4-translated SIIT, multicast, and trailing-dot bypasses.
  - Unconditionally blocked forwarding to GateNx loopback control-plane ports (`DASHBOARD_PORT`, `INTEL_PORT`, active scanner port) even when `SCANNER_ALLOW_PRIVATE=1`, added `Via`/`X-GateNx-Proxy-Loop` `508` loop detection, optional `SCANNER_PROXY_KEY` (`407`/`401`), and defaulted Reverse Shield bind host to `127.0.0.1` with DNS-rebinding/Host/Origin/rate-limit enforcement and RFC 3986 multi-header `Location` rewriting.
  - Added Stage 1a HTTP response header prompt-injection scanning & stripping, stripped `Set-Cookie`/state headers on all blocked/error responses, fixed `_looks_like_text_payload()` polyglot sniffing & UTF-16/UTF-32 BOM/charset decoding, and redacted URL queries, `Set-Cookie`, sensitive headers, and payload previews (<=120 chars) in forensic logs.
- **Gateway & Intel Hardening (`gatenx.gateway`, `gatenx.intel`, `gatenx.classifier`, `gatenx.policy`, `gatenx.settings`):**
  - Removed destructive Ollama endpoints (`/api/pull`, `/api/copy`, `/api/delete`) from `_SAFE_AUX_POST_PATHS`, enforced canonical path traversal rejection, Host/Origin/JSON `Content-Type` validation, duplicate `Content-Encoding` rejection (`415`), separate un-evictable per-IP + per-agent rate limiters across all HTTP methods, and full multi-turn untrusted segment inspection with fail-closed `assess_segments` handling.
  - Normalized Unicode Format (`Cf`) + Tag ASCII smuggling (`U+E0020..U+E007E`) and UTF-16 surrogates before regex, neural, and JSONL logging; added strict `d3` answer validation (rejecting NaN/missing keys), strict fail-closed fallback when `d3` is down, collision-proof JSON cache keys, and pinned HuggingFace model revision (`DEFAULT_MODEL_REVISION`) with `use_safetensors=True`.
  - Fixed environment-variable precedence (`apply_env_overrides`) over `settings.json`, reset strict toggles on mode transitions, and revoked all GateNx CAs on macOS before renewal and in `gatenx untrust-ca`.

### Deep Inbound Artifact Shield & Multi-Protocol Adapter Hardening (`gatenx.artifact_scanner`, `gatenx.adapters`)
- **Multi-Protocol Adapter Coverage (`gatenx.adapters`, `gatenx.gateway`):**
  - Added iterative schema string extraction & in-place stripping across arbitrary nesting depth (`$defs`, `definitions`, `enum`, `const`, `default`, `examples`, `title`, `prefixItems`, `patternProperties`, `anyOf`/`oneOf`/`allOf`), legacy `functions[]`, OpenAI custom/MCP tools, Anthropic `input_examples` & `mcp_servers[].url`, Responses `shell_call_output`/`computer_call_output`/`apply_patch_call_output`/`mcp_list_tools`/`mcp_call.error`/`file_search_call`/`code_interpreter_call`, `*_tool_result`, completions `suffix`, Ollama `raw=true` prompt prepend, and spotlighting parity.
- **Artifact Shield Bypass Closures (`gatenx.artifact_scanner`):**
  - Removed polyglot mutual exclusions (inspecting non-empty ZIP prefixes), added unified bounded multi-member stream decompression (`gzip`/`bz2`/`xz`/`lzma`/RFC 1950 `zlib`) with recursive nested archive inspection (up to depth 3), pre-skip TAR header size caps, V7 TAR detection, ZIP `0x7075` Unicode Path validation/stripping, ratio caps, canonical `posixpath.normpath` + `Content-Disposition` `filename*` parsing, and intra-archive symlink/hardlink checks.
  - Extended pickle/serialization defense to multi-object streams past `STOP`, headerless/protocol-0/1 pickles, NumPy `.npy`/`.npz`, SQLite `pos+1` + compressed/proto-0 scans, and fail-closed inline header/body pickle scanning across all response headers.
  - Hardened native binary checks (macOS `FAT_MAGIC_64`/`FAT_CIGAM_64`/`FAT_CIGAM`, structural `0xCAFEBABE`, `.bundle`/`.node`), `.git/config` continuations/quoted subsections/gitfile `gitdir:`/`commondir`, SSH `Keyword=value`/`PKCS11Provider`/`Include`, kubeconfig O(n) flow+JSON+escape sanitization with post-sanitization verification, AST-based `setup.py` inspection, `pyproject.toml`/`setup.cfg` (`tomllib`), `sitecustomize`/`usercustomize`/`site.py`/CR-newline `.pth`, Node `preprepare`/`postprepare`/`binding.gyp`/`.yarnrc.yml`/`.pnpmfile.cjs`/`.npmrc` `git =`, XML colon-entity & YAML numeric/cyclic anchor bombs, and UTF-16/UTF-32 text decoding.

### Guardrails, Terminal Safety & Supply-Chain Hardening (`gatenx.guardrails`, `gatenx.status`, `Dockerfile`, `docker-compose.yml`, `setup.sh`, `.github/workflows/ci.yml`)
- **Complete Opt-in PII Redaction & Passive Response Auditing (`gatenx.guardrails`):**
  - Rewrote `redact_body_in_place()` iteratively with no depth-8 fail-open cutoff, covering Anthropic `tool_use.input`, OpenAI `file`/`input_file`, `tools[]`, `functions[]`, `mcp_servers[]`, `messages[].function_call`, and `suffix` while preserving structural protocol fields.
  - Extended `ResponseAuditor._extract_response_text()` to parse Ollama `/api/chat` & `/api/generate` (JSON + NDJSON streaming), OpenAI `/v1/completions` (JSON + SSE), legacy `function_call`, custom tool calls, OpenAI Responses `local_shell_call`/`custom_tool_call`/`code_interpreter_call`/`apply_patch_call` (JSON + SSE), and Anthropic `mcp_tool_use`/`server_tool_use`/`thinking` blocks; fixed trailing-dot `\b` bug in `git_dumper_checkout`.
- **Terminal Escape Sanitization (`gatenx.status`):**
  - Stripped 7-bit/8-bit ANSI CSI, OSC (including OSC 52 clipboard and OSC 8 hyperlinks), DCS/APC, and all C0/C1 control characters from every log-derived field before rendering `gatenx --status`.
- **Container, Setup & CI Supply-Chain Hardening (`Dockerfile`, `docker-compose.yml`, `setup.sh`, `requirements-build.txt`, `.github/workflows/ci.yml`):**
  - Pinned `Dockerfile` base image to immutable multi-arch OCI digest (`python:3.12-slim@sha256:...`), added hash-pinned `requirements-build.txt` (`--require-hashes --only-binary=:all:`) with `--no-build-isolation` across `Dockerfile`, `setup.sh`, and CI, pinned `torch>=2.6.0`, locked `/app` read-only (`chmod -R a-w /app`), and added `read_only: true`, `cap_drop: [ALL]`, `no-new-privileges:true`, `tmpfs`, and auth env forwarding to `docker-compose.yml`.
  - Anchored `setup.sh` to `SCRIPT_DIR`, added SHA-256 manifest digest verification for pulled Ollama `d3:2b`, and pinned all GitHub Actions in `.github/workflows/ci.yml` to immutable 40-char commit SHAs with `persist-credentials: false`.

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
