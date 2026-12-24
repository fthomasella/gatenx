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
- **No raw prompts in logs:** audit JSONL logs store pattern metadata and bounded snippets (<=120 chars), never full prompt bodies; writes are protected by thread locks and `flock`.
- **Safe network defaults & control-plane auth:** all services bind to `127.0.0.1` by default; optional constant-time (`hmac.compare_digest`) API key protection via `GATENX_API_KEY` on the Gateway; Dashboard `POST /api/settings` enforces localhost/Origin/Host validation, CSRF header checks, **and** a per-startup in-memory admin token (`GATENX_ADMIN_TOKEN`, never persisted to disk or served in `GET /` HTML), with `--lock-settings` / `GATENX_DASHBOARD_READONLY=1` read-only mode. `gatenx run` scrubs `GATENX_ADMIN_TOKEN` and `GATENX_API_KEY` from child agent environments so protected agents cannot disable GateNx.
- **Certificate & TLS hardening (Content Scanner):** strict RFC 1123/IP hostname validation blocks OpenSSL Subject/SAN injection and path traversal; leaf certs are generated atomically under a lock; CA private keys use mode `0600`; minimum TLS version is `1.2`; `gatenx run` uses per-process `ca-bundle.pem` without touching the OS trust store (`gatenx --setup` defaults OS trust to No, and `gatenx untrust-ca` revokes it cleanly).
- **Decompression, memory-bomb, tarpit & large-body coverage:** `Content-Length` validation, 10 MB hard read cap, bounded HTTP gzip/deflate and standalone `.gz`/`.bz2`/`.xz`/zlib decompression bomb blocking, TAR header size pre-checks, parser memory-bomb defense (XML Billion Laughs / Quadratic Blowup, YAML anchor/alias DAG expansion, deeply nested JSON), hard wall-clock upstream response deadlines (`SCANNER_RESPONSE_TIMEOUT`, single-syscall `read1()` against slow-drip HTTP tarpits), Slowloris client socket timeouts, request authority-smuggling checks, binary-magic + UTF-8 content sniffing (catching text injections served under spoofed/binary `Content-Type` headers), and 512 KB signature + distributed/HTML-comment/cue-directed neural coverage.
- **SSRF protection:** the Content Scanner blocks loopback, private RFC 1918/ULA, and cloud metadata (`169.254.169.254`) targets by default (`SCANNER_ALLOW_PRIVATE=0`).
- **XSS-safe Dashboard:** all untrusted log fields are HTML-escaped before rendering and served with `Content-Security-Policy` and `X-Content-Type-Options: nosniff`.
- **Unicode anti-evasion:** NFKC normalization and zero-width invisible character stripping run before regex and neural scoring.
- **Secure & fail-closed defaults:** GateNx defaults to `strict` mode (`enforce` + `spotlighting` on the LLM Gateway, `strict` artifact blocking on the Content Scanner), and when detection layers are unavailable in `strict`/`balanced` modes, untrusted content fails closed.

## Threat Model

GateNx defends AI agents against **inbound indirect prompt injection**, **goal hijacking**, **MCP tool description poisoning**, **slow-drip HTTP tarpits & parser/decompression memory bombs**, and **downloaded artifact / implicit code-execution traps** (poisoned `.git/config`, binary & inline base64 pickles, PEP 552 shadowed `.pyc` bytecode, Zip-Slip / Tarbombs, native `.so`/ELF extensions, cloud credential-exec hooks, PEP 517 Python SDK hooks, and npm `package.json`/`.npmrc` lifecycle hooks) across OpenAI Chat, OpenAI Responses, Anthropic Messages, and HTTP/HTTPS web content.

By design, outbound inspection (`ResponseAuditor`) is **strictly passive** (alert-only) so security-testing, coding, and research agents can legitimately transmit PoCs and tool calls without being broken.

GateNx does **not** claim to solve:
- Model-level alignment/jailbreak vulnerabilities when a trusted operator deliberately jailbreaks their own model
- Adversarial image/audio/multimodal steganography (classifiers are text-only)
- Compromised upstream LLM model weights

## Defense in Depth

Prompt injection remains an open research problem. Pair GateNx with least-privilege tool permissions, network egress allowlists, sandboxed execution, and human approval gates for irreversible actions.
