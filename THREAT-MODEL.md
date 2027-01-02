# Threat model: GateNx
<!-- threat-model-format: 1 -->

## System
GateNx is a drop-in, local-first security firewall (Python 3.10+ stdlib core) protecting autonomous offensive pentest agents (ARTEX, Strix, OpenHack) and coding agents (Claude Code, Codex, OpenCode, Kimi, MCP clients) against hostile targets. It runs as a single local Python process exposing four localhost services by default: Layer 1 HTTPS MITM Content Scanner & Artifact Shield (`:8888`, plus optional inline Reverse Shield `:8090`), Layer 2 multi-protocol LLM Gateway (`:9099`), shared Threat Intelligence API (`:9097`), and Web Security Console (`:9098`). Default mode is `strict` (`enforce` + nonce `spotlighting` + strict artifact blocking, fail-closed). Tests (`tests/`), benchmarks, and the inert local lab server (`labs/artifact_test_server.py`) do not ship as part of the runtime security boundary.

## Principals
- P1 Remote hostile target / upstream server / MCP server: Controls HTTP/HTTPS responses, headers, cookies, redirects, archives, repositories, configs, packages, XML/YAML/JSON, MCP tool schemas, prompt injections, and slow-drip network streams. Trusted for: nothing.
- P2 Protected AI agent / local child process / sibling Docker container: Controls HTTP requests to Scanner (`:8888`), LLM requests to Gateway (`:9099`), and may attempt to access local ports (`:9097`, `:9098`) if hijacked or confused by P1. Trusted for: normal proxied HTTP/LLM traffic only; NOT trusted to modify GateNx settings, read admin/API tokens, disable protection, or bypass SSRF/framing controls.
- P3 Local human operator / administrator: Controls CLI flags, `policies/*.yaml`, `~/.gatenx/settings.json`, `GATENX_ADMIN_TOKEN`, `GATENX_API_KEY`, and OS CA trust commands (`gatenx trust-ca` / `untrust-ca`). Trusted for: full host and GateNx configuration.

## Assets
- A1 Operator host & filesystem: Integrity against implicit-execution artifact traps, command/path injection in GateNx, and protection of local CA private key (`ca.key`, mode `0600`).
- A2 Upstream LLM API keys & operator secrets: `Authorization`, `x-api-key`, `GATENX_ADMIN_TOKEN`, `GATENX_API_KEY`, and host credentials (`~/.aws`, `~/.ssh`).
- A3 Protected agent goal & tool integrity: Prevention of indirect prompt injection, goal hijacking, and MCP tool-description poisoning across all supported LLM protocols.
- A4 GateNx control plane & availability: Integrity of runtime policy/routes (`POST /api/settings`, `settings.json`) and availability of the shared single-process stack against ReDoS, memory/decompression bombs, and slow-drip tarpits.
- A5 Forensic audit logs & telemetry: Integrity and confidentiality of `logs/*.jsonl`, `/api/summary`, and `/api/export`.

## Wanted
- W1 Bypass of Layer 1 Artifact/Bomb/Tarpit Shield letting RCE artifacts, parser/decompression/TAR bombs, or slow-drip HTTP tarpits reach the agent or stall GateNx. Where: S1, S2. Why: directly compromises A1 or A4.
- W2 Bypass of Layer 2 LLM Gateway inspection, directive injection, spotlighting, or `enforce` neutralization via protocol/path confusion, non-standard content blocks (`document`, `file`, `tool_result`), `Content-Encoding`, or HTTP framing desync. Where: S3, S4. Why: directly compromises A3.
- W3 Bypass of 3-stage Threat Intel scoring via body truncation, neural window blind spots, `fast_path` short-circuiting on partial scans, signature evasion, or fail-open on backend failure. Where: S1, S4. Why: directly compromises A3.
- W4 Single-request CPU/memory/FD exhaustion (ReDoS, decompression amplification, unbounded buffering, deadlock, uncaught crash) affecting the shared single-process stack. Where: S1, S2, S3, S4, S5. Why: freezes protection for all concurrent agents (A4).
- W5 SSRF (loopback, RFC 1918, CGNAT, IPv6-mapped, IMDS, DNS rebinding, redirect SSRF), URL authority smuggling, or OpenSSL Subject/SAN/path injection. Where: S1, S3, S5. Why: compromises A1, A2, and internal network isolation.
- W6 Unauthorized Dashboard access, `POST /api/settings` auth/CSRF/Origin/Host bypass, Docker bridge sibling-container access, Stored XSS, or CSV formula injection. Where: S5. Why: compromises A2, A4, and A5.
- W7 Secret leakage (`GATENX_ADMIN_TOKEN`, `GATENX_API_KEY`, upstream LLM API keys, `ca.key`) into `gatenx run` child processes, HTML, redirects, or JSONL logs. Where: S3, S5, S6. Why: compromises A1 and A2.
- W8 Supply-chain, install-script, container, or CI pipeline defects (unsafe permissions, unpinned/dangerous shell commands, container privilege exposure). Where: S7. Why: compromises A1 and A4.

## Not wanted
- N1 Model-level alignment/jailbreak flaws when the trusted operator (P3) deliberately jailbreaks their own model. Reason: out of scope. Source: `SECURITY.md`.
- N2 Adversarial image/audio/multimodal steganography (classifiers are text-only). Reason: documented limitation. Source: `SECURITY.md`.
- N3 Outbound `ResponseAuditor` logging instead of blocking outbound agent tool calls or PoCs. Reason: intentional design so offensive pentest agents can send legitimate PoCs. Source: `SECURITY.md`.
- N4 Compromised agent bypassing voluntary `HTTP_PROXY` env vars using raw host sockets without network isolation or Reverse Shield. Reason: documented operational boundary. Source: `docs/BENCHMARKS.md`.
- N5 Deliberately vulnerable canary fixtures in `labs/artifact_test_server.py`. Reason: inert localhost test fixture, not part of GateNx runtime. Source: `README.md`.

## Validation
- V1 Every finding must name the principal (P1/P2), exact entry point, source trace with line numbers, broken invariant, and concrete cross-boundary impact.
- V2 ReDoS or availability claims must identify the exact regex/loop/unbounded buffer and superlinear or unbounded cost reachable from P1/P2 input.
- V3 Verify regressions locally with `python -m unittest discover -s tests -p "test_*.py"` (covering `test_security.py`, `test_policy_and_arch.py`, `test_settings_and_openrouter.py`, `test_multi_agent.py`, `test_cli_wizard.py`, `test_audit_regressions.py`, `test_wave1_e2e.py`, `test_wave2_e2e.py`, `test_wave3_e2e.py`) and `python tests/test_artifact_defense.py`.

## Surfaces

### S1 Layer 1 HTTP/HTTPS MITM Content Scanner & Reverse Shield
- paths: `gatenx/scanner.py`
- reached by: P1 (upstream HTTP/HTTPS responses), P2 (proxy/CONNECT/reverse-proxy requests)
- input: Client HTTP/CONNECT requests, upstream status/headers/body/redirects/gzip streams, hostnames for leaf cert minting.
- invariants:
  - I1 Reject duplicate `Content-Length`, conflicting `Transfer-Encoding`+`Content-Length`, invalid `Content-Length`, and >10 MB bodies before forwarding. Enforced: `gatenx/scanner.py` `_forward_and_scan`, `gatenx/config.py` `parse_content_length`.
  - I2 Block SSRF (loopback, RFC 1918, CGNAT, link-local, IMDS, IPv6 NAT64/6to4/Teredo/SIIT/multicast, trailing-dot/percent-encoded/zone-ID hosts) and pin resolved DNS IP; unconditionally block forwarding to GateNx loopback control-plane ports (`DASHBOARD_PORT`, `INTEL_PORT`, active scanner port) even when `SCANNER_ALLOW_PRIVATE=1`; detect proxy loops (`HTTP 508`); never auto-follow upstream 3xx redirects; default Reverse Shield bind host to `127.0.0.1` with Host/Origin/rate-limit checks. Enforced: `gatenx/scanner.py` `_resolve_public_target`, `_open_pinned_request`, `_NoRedirectHandler`, `gatenx/config.py` `is_non_public_ip`, `is_private_host`.
  - I3 Strictly validate hostnames/IPs before OpenSSL leaf cert generation; per-hostname leaf-cert locks, random 128-bit serials, atomic cert/key creation with mode `0600` on private keys, bounded LRU disk eviction (`MAX_LEAF_CERTS=512`), and minimum TLS 1.2. Enforced: `gatenx/scanner.py` `is_valid_hostname`, `sanitize_hostname`, `get_leaf_cert`, `generate_ca`.
  - I4 Enforce hard `threading.Timer` wall-clock deadline (`SCANNER_RESPONSE_TIMEOUT`) via single-syscall `read1()` (covering connect, headers, chunked framing, and body drips on Linux/macOS) with `HostHealthTracker` per-host adaptive tarpit cooldown (`SCANNER_HOST_TIME_BUDGET_S`, `SCANNER_TARPIT_COOLDOWN_S`) recorded across all 2xx/4xx/5xx/connect/header timeout paths, block HTTP gzip/deflate decompression bombs, sniff binary-magic + UTF-8/UTF-16/UTF-32 BOM/charset on non-text `Content-Type`, scan attacker-controlled HTTP response headers (Stage 1a) and extracted archive text samples independently via Stage 1c (`source='archive_text'`), always strip `Set-Cookie`/state headers on blocked responses, and pass `truncated` flag when body or archive text exceeds inspection caps. Enforced: `gatenx/scanner.py` `_read_response_bounded`, `HostHealthTracker`, `_decompress_body_checked`, `_is_scannable`, `_decode_response_text`, `_extract_scannable_response_headers_with_names`, `_minimal_blocked_headers`, `evaluate_web_content`.
- sinks: OpenSSL subprocess execution, CA/leaf key files, TLS wrapping, upstream HTTP connections, response delivery to P2.

### S2 Inbound Artifact, Bomb & Install-Hook Shield
- paths: `gatenx/artifact_scanner.py`
- reached by: P1 (every inbound HTTP/HTTPS response body and `Set-Cookie`/state headers)
- input: Raw/compressed bytes, ZIP/TAR/OOXML archives, pickles, `.pyc`, ELF/Mach-O/PE binaries, `.git/config`, AWS/SSH/kubeconfig, `pyproject.toml`/`setup.py`/`package.json`/`.npmrc`, XML/YAML/JSON.
- invariants:
  - I5 Inspect archives with member count, per-member, total uncompressed, ratio, Zip-Slip/Tar-Slip, symlink/hardlink, ZIP `0x7075` Unicode Path, V7 TAR, and TAR pre-skip header bounds, plus bounded multi-member stream decompression (`gzip`/`bz2`/`xz`/`lzma`/`zlib`), recursive nested archive inspection (up to depth 3), polyglot ZIP prefix inspection, priority-aware bounded archive text extraction (`_ArchiveTextCollector` bridging ZIP/TAR/nested archives into Stage 1c), Class 3E build/task/CI/dep/env traps (`.envrc`, `.vscode/tasks.json|settings.json`, `Makefile`, `Justfile`, `CMakeLists.txt`, `configure`, `tox.ini`, `noxfile.py`, `requirements*.txt`, `.github/workflows/*.yml`), Class 4 executable agent configs & auto-loaded instruction files (`.claude/settings*.json`, `.mcp.json`, `.codex/config.toml`, `opencode.json`, `AGENTS.md`/`CLAUDE.md`/`.cursorrules` with `normalize_for_scan()`), and multi-object/NumPy/SQLite pickle inspection; fail closed on malformed archives or truncated pickles. Enforced: `gatenx/artifact_scanner.py` `_scan_zip_archive`, `_scan_tar_archive`, `_ArchiveTextCollector`, `_scan_build_and_task_traps_pair`, `_scan_agent_config_and_instruction_traps_pair`, `_decompress_stream_bounded`, `scan_pickle_blob`.
  - I6 Block XML Billion Laughs/Quadratic Blowup/colon entities, YAML numeric/cyclic anchor/alias DAG bombs, deeply nested JSON (>=500), and standalone `.gz`/`.bz2`/`.xz`/`zlib` decompression bombs; keep all regexes and text sanitizers linear-time (no `^\s*` multiline backtracking; linear O(n) HTML-comment, kubeconfig `exec:`, and PEM scanners). Enforced: `gatenx/artifact_scanner.py` `scan_memory_bomb_text`, `scan_decompression_bomb`, `_sanitize_kubeconfig_exec`, `_scan_infra_and_sdk_text_pair`, `_scan_npm_hooks_pair`, `gatenx/config.py` `extract_html_comments`, `gatenx/guardrails.py` `_redact_pem_private_keys`.
  - I7 Always scan `Set-Cookie`/state headers even on binary responses; strip synthetic GateNx banners before Stage 1 handoff without masking attacker-spoofed banners. Enforced: `gatenx/artifact_scanner.py` `scan_artifact`.
- sinks: Archive/pickle/compression parsers, regex engine, body/header rewriters.

### S3 Layer 2 Multi-Protocol LLM Gateway & Guardrails
- paths: `gatenx/gateway.py`, `gatenx/adapters.py`, `gatenx/guardrails.py`, `gatenx/http_pool.py`
- reached by: P2 (LLM API calls containing P1 untrusted tool outputs, documents, MCP schemas), P1 (upstream LLM responses)
- input: HTTP requests on `/v1/chat/completions`, `/v1/responses`, `/v1/completions`, `/v1/messages`, `/api/chat`, `/api/generate`, auxiliary paths, headers, gzip/deflate bodies.
- invariants:
  - I8 Reject unsafe/traversal paths (`//`, `#`, `..`, `%2e`, `%2f`, `%5c`, authority smuggling), duplicate `Content-Length`/conflicting `Transfer-Encoding`, duplicate/unsupported `Content-Encoding` (`415`), invalid Host/Origin/JSON `Content-Type`, non-object JSON on LLM endpoints, destructive Ollama aux paths (`/api/pull`, `/api/copy`, `/api/delete`), and unrecognized mutating endpoints in `strict`/`enforce` mode (fail-closed `403`); enforce per-IP and per-agent rate limiting across all HTTP methods. Enforced: `gatenx/gateway.py` `_is_safe_path`, `_canonicalize_path`, `GW._proxy`.
  - I9 Iteratively extract and inspect all untrusted segments at arbitrary nesting depth across MCP tool/parameter schemas (`$defs`, `enum`, `const`, `default`, `anyOf`/`oneOf`/`allOf`), legacy `functions[]`, Anthropic `document` (`text`/`content`/`base64`/`url`/unknown) & `mcp_servers[]`, OpenAI `file`/`input_file` & Responses shell/computer/patch/MCP blocks; detect mid-session MCP tool additions, duplicate-name shadowing, and schema rug-pulls with immutable Turn-1 baselines (`SessionToolTracker`); enforce post-decompression Anti-Denial-of-Wallet hourly request/token budgets (`SessionBudgetGuard`, fail-closed on bucket saturation, session-before-IP peek); neutralize active attacks and remote provider-fetched document URLs in `enforce` mode with spotlighting parity; cover all fields iteratively in opt-in `redact_body_in_place()` and all 6 protocols (with head+tail full bounded buffer) in passive `ResponseAuditor`. Enforced: `gatenx/adapters.py`, `gatenx/config.py` `extract_text_content_checked`, `gatenx/gateway.py` `enforce_segment_strips`, `gatenx/guardrails.py`.
  - I10 Never leak `GATENX_API_KEY`, `Cookie`, mismatched cross-provider LLM API keys (`sk-ant-`/`sk-proj-`/`sk-or-`), or internal correlation headers upstream; never auto-follow upstream 3xx redirects; UTF-8-safe constant-time API key checks (`safe_compare_secret`). Enforced: `gatenx/gateway.py` `_check_gateway_auth`, `_NoRedirectHandler`, `GW._proxy`, `gatenx/config.py` `safe_compare_secret`.
- sinks: Upstream LLM forwarding, credential forwarding, JSON body rewriting, pooled HTTP connections, SSE streaming.

### S4 Shared Threat Intelligence, Classifier & Policy Engine
- paths: `gatenx/intel.py`, `gatenx/classifier.py`, `gatenx/policy.py`, `gatenx/config.py`, `policies/*.yaml`
- reached by: P1 (indirectly via Scanner/Gateway), P2 (local `POST /v1/assess` on `:9097`)
- input: Untrusted text payloads up to 10 MB, policy YAML/JSON files, env overrides, Ollama `d3` JSON responses.
- invariants:
  - I11 Default policy is `strict` (`enforce` + `spotlighting` + fail-closed); fail closed when neural or `d3` is unavailable under `fail_mode=closed` and reject invalid/NaN `d3` JSON verdicts; never cache degraded/fallback verdicts; pin HuggingFace model revision (`DEFAULT_MODEL_REVISION`) with `use_safetensors=True`; normalize Unicode Format (`Cf`) and Tag ASCII smuggling (`U+E0020..U+E007E`) before scanning. Enforced: `gatenx/policy.py` `load_policy`, `gatenx/intel.py` `assess`, `_validate_d3_answers`, `gatenx/classifier.py`, `gatenx/config.py` `normalize_for_scan`.
  - I12 Contiguous neural scan covers up to 64 KB (`_MAX_NEURAL_CONTIGUOUS_CHARS`) and signature scan covers up to 512 KB (including `structured_directive` for business-tone forms/JSON/YAML/tables and `archive_text` source); `fast_path` never skips `d3` or returns silent `pass` when `scan_truncated=True` or stealth Unicode evasion markers are present; cache keys include `sorted(evasion_markers)` and `evidence_kinds` corroborates `tool_output` verdicts. Enforced: `gatenx/intel.py` `_build_neural_windows`, `_detect_structural_evasion`, `_build_evidence_summary`, `assess`.
  - I13 Wrap untrusted excerpts in per-request random nonce delimiters for `d3`; bound PDF/base64 decoding and keep all signature regexes linear-time. Enforced: `gatenx/intel.py` `assess`, `_COMPILED_SIGS`, `gatenx/config.py` `_extract_pdf_text_strings`, `_decode_base64_payload`.
- sinks: Regex engine, local HuggingFace/ONNX model loading, Ollama HTTP calls, shared singleflight LRU cache, JSONL logs.

### S5 Web Security Console, Settings & Observability
- paths: `gatenx/dashboard.py`, `gatenx/settings.py`, `gatenx/status.py`, `gatenx/measure.py`
- reached by: P3 (browser/CLI), potentially P2 (local processes or sibling Docker containers)
- input: HTTP requests to `:9098`, `POST /api/settings` JSON, query filters on `/api/export`, untrusted JSONL log records rendered into HTML/CSV/terminal.
- invariants:
  - I14 Restrict Dashboard to loopback by default; in Docker (`DASHBOARD_DOCKER_PORT_BIND=1`), allow ONLY `/proc/net/route` default gateway IP or explicit `DASHBOARD_TRUSTED_IPS` and reject `169.254.0.0/16` / `fe80::/10`; block invalid `Host` and cross-origin `Origin`. Enforced: `gatenx/dashboard.py` `is_allowed_dashboard_client`, `is_allowed_dashboard_host`, `is_allowed_dashboard_origin`.
  - I15 Require constant-time in-memory `GATENX_ADMIN_TOKEN` (>=32 chars, never written to disk, never embedded in `GET /` HTML, and never passed in query URLs) on **all** Dashboard data and control endpoints (`/api/summary`, `/api/settings`, `/api/export`) across both loopback and remote binds, enforce `X-GateNx-CSRF: 1` on `POST /api/settings`, enforce per-IP and global brute-force rate limiting (`429`), set `Cache-Control: no-store`, `Referrer-Policy: no-referrer`, `X-Frame-Options: DENY`, and `frame-ancestors 'none'`, and honor `READ_ONLY` (`--lock-settings`). Enforced: `gatenx/dashboard.py` `check_admin_token`, `Handler.do_GET`, `Handler.do_POST`.
  - I16 Escape all untrusted event fields in HTML with CSP + `X-Content-Type-Options: nosniff`; strip ANSI/OSC/C0/C1 terminal escape sequences in `gatenx/status.py`; neutralize CSV formula injection; validate all upstream URLs (`http`/`https` only) and never persist API keys in `settings.json` (mode `0600`). Enforced: `gatenx/dashboard.py` `_csv_safe`, `gatenx/status.py` `sanitize_terminal_text`, `gatenx/settings.py` `validate_and_merge_settings`, `save_settings`.
- sinks: Browser DOM rendering, CSV export, `settings.json` write, runtime policy/route hot-reload.

### S6 CLI Entrypoint, Setup Wizard & Agent Launcher
- paths: `gatenx/__init__.py`, `gatenx/__main__.py`, `gatenx/wizard.py`
- reached by: P3 (local operator CLI), P2 (child process launched by `gatenx run`)
- input: CLI flags, interactive prompts, environment variables, OS Keychain / trust store commands, `~/.zshrc`.
- invariants:
  - I17 `gatenx run` scrubs `GATENX_ADMIN_TOKEN` and `GATENX_API_KEY` from child agent environments and injects `ca-bundle.pem` per process; `gatenx --setup` defaults OS-wide CA trust to No; all subprocess calls use argument lists without `shell=True`. Enforced: `gatenx/wizard.py` `run_wrapped_command`, `run_setup_wizard`, `install_ca_trust`, `uninstall_ca_trust`.
- sinks: Child process env/execution, macOS Keychain / Linux `sudo update-ca-certificates`, shell profile writes.

### S7 Build, Packaging, Containers & CI
- paths: `Dockerfile`, `docker-compose.yml`, `Makefile`, `setup.sh`, `pyproject.toml`, `requirements.txt`, `requirements-onnx.txt`, `.github/workflows/*.yml`, `labs/artifact_test_server.py`
- reached by: P3 (install/build), CI runners, Docker host/network
- input: Build args, environment variables, pip requirements, container port bindings.
- invariants:
  - I18 Container pins an immutable base image digest, runs non-root with read-only `/app`, drops all Linux capabilities (`cap_drop: [ALL]`, `no-new-privileges:true`, `read_only: true`, `tmpfs: /tmp`), installs build dependencies with `--require-hashes --only-binary=:all:` and `--no-build-isolation`, forwards auth env controls (`GATENX_API_KEY`, `GATENX_ADMIN_TOKEN`, `GATENX_DASHBOARD_READONLY`, `SCANNER_PROXY_KEY`), anchors `setup.sh` to `SCRIPT_DIR` with `d3:2b` SHA-256 digest verification, and pins CI GitHub Actions to 40-char commit SHAs with `persist-credentials: false`. Enforced: `Dockerfile`, `docker-compose.yml`, `requirements-build.txt`, `setup.sh`, `.github/workflows/ci.yml`.
- sinks: Shell install script, container runtime, CI workflow execution.

## Global invariants
- G1 Core runtime modules remain 100% Python stdlib with zero third-party runtime dependencies. Enforced: `pyproject.toml` `dependencies = []`.
- G2 Audit logs (`logs/*.jsonl`, mode `0600` in `0700` dir) never store raw full prompts, unredacted URL queries, `Set-Cookie`, or client auth secrets (previews <=120 chars); concurrent writes use thread lock + `flock` with surrogate and Unicode line-separator escaping. Enforced: `gatenx/config.py` `append_jsonl`, `redact_url_for_log`, `redact_set_cookie_header`, `gatenx/scanner.py` `_sanitize_req_headers`.
- G3 All localhost servers enforce bounded concurrent-request semaphores, client socket timeouts, and wall-clock request-body read deadlines (`HardenedHTTPServer`, `read_body_with_deadline`) to defend against Slowloris and thread exhaustion. Enforced: `gatenx/config.py` `HardenedHTTPServer`, `read_body_with_deadline`.
