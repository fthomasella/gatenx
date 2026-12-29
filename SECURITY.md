# Security Policy

## Reporting a Vulnerability

If you discover a security vulnerability in GateNx, please **do not open a public issue**.

Use GitHub's private vulnerability reporting instead:
- **GitHub Security Advisories:** https://github.com/fthomasella/gatenx/security/advisories/new

Please include:
- Description of the vulnerability and affected component
- Steps to reproduce or minimal PoC
- Potential impact
- Suggested fix (if any)

We aim to acknowledge reports within 48 hours.

## Security Hardening in GateNx

Because GateNx sits directly in the LLM and HTTP request path, we harden the gateway itself as a high-value target:

- **Zero-dependency core:** `gateway.py`, `adapters.py`, `artifact_scanner.py`, `config.py`, `policy.py`, `guardrails.py`, and `http_pool.py` use only the Python standard library — minimal supply-chain surface.
- **No raw prompts in logs & terminal-safe monitoring:** audit JSONL logs store pattern metadata, redacted URLs/headers, and bounded snippets (<=120 chars), never full prompt bodies; writes use `0600` permissions, surrogate/line-separator sanitization, thread locks, and `flock`. `gatenx --status` strips ANSI/OSC/C0/C1 terminal escape sequences from all log-derived fields.
- **Safe network defaults & control-plane auth:** all services (including Reverse Shield) bind to `127.0.0.1` by default; optional constant-time (`hmac.compare_digest`) auth via `GATENX_API_KEY` (Gateway/Intel) and `SCANNER_PROXY_KEY` (Content Scanner); Dashboard enforces localhost/Origin/Host validation, brute-force rate limiting, **and** a per-startup in-memory admin token (`GATENX_ADMIN_TOKEN`, >=32 chars, never persisted to disk or served in `GET /` HTML) on **all** `/api/summary`, `/api/settings`, and `/api/export` endpoints, with `--lock-settings` / `GATENX_DASHBOARD_READONLY=1` read-only mode. `gatenx run` scrubs `GATENX_ADMIN_TOKEN` and `GATENX_API_KEY` from child agent environments so protected agents cannot tamper with GateNx.
- **Certificate & TLS hardening (Content Scanner):** strict RFC 1123/IP hostname validation blocks OpenSSL Subject/SAN injection and path traversal; leaf certs use per-hostname locks, random 128-bit serials, atomic tempfile swap, and bounded LRU disk eviction; CA private keys use mode `0600`; minimum TLS version is `1.2`; `gatenx run` uses per-process `ca-bundle.pem` without touching the OS trust store (`gatenx --setup` defaults OS trust to No, and `gatenx untrust-ca` revokes all GateNx CAs cleanly).
- **Decompression, memory-bomb, tarpit, ReDoS & large-body coverage:** `HardenedHTTPServer` bounded concurrency semaphores and wall-clock request-body read deadlines; strict `Content-Length` validation; 10 MB hard read cap; bounded multi-member stream decompression (`gzip`/`bz2`/`xz`/`lzma`/`zlib`) and recursive nested archive inspection (up to depth 3); TAR pre-skip header size checks; linear O(n) HTML-comment, PEM, and kubeconfig scanners; parser memory-bomb defense (XML Billion Laughs/colon entities, YAML numeric/cyclic anchor bombs, deeply nested JSON); hard `threading.Timer` wall-clock upstream response deadlines (`SCANNER_RESPONSE_TIMEOUT`); binary-magic + UTF-8/UTF-16/UTF-32 content sniffing; HTTP response-header prompt-injection scanning; and 512 KB signature + distributed/HTML-comment/cue-directed neural coverage.
- **SSRF & loop isolation:** the Content Scanner blocks loopback, RFC 1918/ULA, CGNAT, IPv6 NAT64/6to4/Teredo/SIIT/multicast, and cloud metadata (`169.254.169.254`) targets by default (`SCANNER_ALLOW_PRIVATE=0`), unconditionally denies forwarding to GateNx loopback control-plane ports even when `SCANNER_ALLOW_PRIVATE=1`, and detects proxy loops (`HTTP 508`).
- **XSS-safe Dashboard:** all untrusted log fields are HTML-escaped before rendering and served with `Content-Security-Policy` (`frame-ancestors 'none'`), `X-Frame-Options: DENY`, `Cache-Control: no-store`, `Referrer-Policy: no-referrer`, and `X-Content-Type-Options: nosniff`.
- **Unicode anti-evasion & pinned supply chain:** NFKC normalization, Unicode Format (`Cf`) stripping, and Tag ASCII smuggling (`U+E0020..U+E007E`) decoding run before regex and neural scoring. Neural weights pin an explicit HuggingFace commit revision (`GATENX_MODEL_REVISION`) with `use_safetensors=True`; container builds pin immutable base image digests, read-only `/app`, `cap_drop: [ALL]`, and hash-pinned build dependencies (`--no-build-isolation`).
- **Secure & fail-closed defaults:** GateNx defaults to `strict` mode (`enforce` + `spotlighting` on the LLM Gateway, `strict` artifact blocking on the Content Scanner), and when detection layers are unavailable in `strict`/`balanced` modes, untrusted content fails closed.

## Threat Model

See the full architecture threat model in [`THREAT-MODEL.md`](THREAT-MODEL.md). GateNx defends AI agents against **inbound indirect prompt injection**, **goal hijacking**, **MCP tool description poisoning**, **slow-drip HTTP tarpits & parser/decompression memory bombs**, and **downloaded artifact / implicit code-execution traps** (poisoned `.git/config`, binary, NumPy, SQLite & inline base64 pickles, PEP 552 shadowed `.pyc` bytecode, Zip-Slip / Tarbombs, native ELF/Mach-O/PE extensions, cloud credential-exec hooks, PEP 517 Python SDK hooks, and npm/Yarn/pnpm lifecycle hooks) across OpenAI Chat, OpenAI Responses, Anthropic Messages, Ollama native endpoints, and HTTP/HTTPS web content.

By design, outbound inspection (`ResponseAuditor`) is **strictly passive** (alert-only) so security-testing, coding, and research agents can legitimately transmit PoCs and tool calls without being broken.

GateNx does **not** claim to solve:
- Model-level alignment/jailbreak vulnerabilities when a trusted operator deliberately jailbreaks their own model
- Adversarial image/audio/multimodal steganography (classifiers are text-only)
- Compromised upstream LLM model weights

## Defense in Depth

Prompt injection remains an open research problem. Pair GateNx with least-privilege tool permissions, network egress allowlists, sandboxed execution, and human approval gates for irreversible actions.
