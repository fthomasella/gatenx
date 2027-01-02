# Contributing to GateNx

Thank you for helping make AI agents safer.

## Ways to Help

- **Report bugs** — open an issue using the bug report template
- **Contribute attack or false-positive samples** — use the Attack / Bypass Sample issue template
- **Improve detection** — add signatures, tune thresholds, or improve protocol adapters
- **Add integration guides** — document setup for additional agent frameworks
- **Report security issues privately** — see [SECURITY.md](SECURITY.md)

## Development Setup

```bash
git clone https://github.com/fthomasella/gatenx.git
cd gatenx

# Fast stdlib-only setup (core gateway + security/policy tests)
./setup.sh --skip-model

# Lightweight neural setup (~200MB ONNX Runtime, no PyTorch)
./setup.sh --onnx

# Full setup (PyTorch + 141M neural classifier + Ollama d3 check)
./setup.sh
```

## Running Tests & Security Gates

Install the local pre-commit security hook once after cloning:

```bash
make install-hooks
```

Run the automated gates locally (all zero-dependency except `make e2e` and `make benchmark`):

```bash
make security-lint # AST zero-deps/unsafe-API linter, 140+ regex ReDoS fuzzer & dogfooding
make unit          # full zero-dependency unittest discovery suite
make artifacts     # Artifact Shield & live HTTPS proxy E2E suite
make mutation      # 34-mutant security-gate mutation check (100% kill rate required)
make test          # runs security-lint + unit + artifacts + mutation
make e2e           # end-to-end 3-stage pipeline tests (neural + d3)
make benchmark     # regex vs neural vs full 3-stage benchmark
```

## Engineering & Security Guidelines

All contributors and coding agents MUST read and follow [AGENTS.md](AGENTS.md) and [THREAT-MODEL.md](THREAT-MODEL.md) before opening a PR. Key invariants enforced automatically by `tests/security_lint.py` and CI:

- **Zero-ReDoS & linear time (CWE-1333 / CWE-407):** No backtracking regexes or `O(N^2)` document scans inside loops. Every compiled regex in `gatenx/` is fuzzed by `tests/security_lint.py`.
- **Fail-closed bounds:** Never silently slice security checks (`items[:64]`, `deque(maxlen=...)`); fail closed on overflow or propagate `truncated=True`.
- **Independent checks:** Never chain independent security inspections with `elif` or `or` short-circuiting.
- **Canonicalize before inspecting:** Decompress `Content-Encoding`, unwrap continuations, parse structured formats, and normalize text before matching or metering.
- **Keep the core stdlib-only:** Every module under `gatenx/` must remain Python 3.10+ stdlib-only (`transformers`/`torch`/`onnxruntime` lazy-loaded only inside `gatenx/classifier.py`).
- **Bounded file/stream I/O:** Never use unbounded `for line in f:` on untrusted or JSONL log files — always use bounded `readline()` with chunked draining.
- **Never block legitimate agent outbound work:** defenses focus on inbound untrusted data (web pages, tool outputs, MCP tool descriptions, downloaded artifacts); outbound response auditing stays passive.
- **Test both sides + mutants:** every new signature, parser, or security gate must include true-positive, true-negative, bypass, and adversarial timing tests plus a mutant in `tests/mutation_check.py`.
- **Keep the repo clean:** never commit `security/`, `images/security/`, internal IPs, local paths, API keys, or private report names.

## Project Structure

```text
gatenx/
├── gatenx/
│   ├── __main__.py        # Unified single-process CLI (`python -m gatenx`)
│   ├── gateway.py         # Multi-protocol LLM Gateway (:9099, stdlib-only)
│   ├── adapters.py        # OpenAI Chat, OpenAI Responses, Anthropic Messages + MCP tool defs
│   ├── guardrails.py      # Passive SSE/JSON response audit, opt-in PII redaction, rate limiter
│   ├── policy.py          # Zero-dep YAML/JSON policy engine (monitor / balanced / strict)
│   ├── config.py          # Shared config, HardenedHTTPServer, thread-safe JSONL & SSRF helpers
│   ├── http_pool.py       # Stdlib HTTP/1.1 keep-alive connection pool
│   ├── classifier.py      # Shared singleton for 141M neural classifier (PyTorch + ONNX Runtime)
│   ├── intel.py           # 3-stage Threat Intelligence API (:9097, neural + 9 sigs + d3 fast-path)
│   ├── scanner.py         # MITM HTTP/HTTPS Content Scanner (:8888, gzip/deflate, SSRF, bypass)
│   ├── dashboard.py       # Interactive Security Console (:9098, live /health, p50/p95, filters)
│   └── status.py          # Terminal status monitor
├── policies/              # Built-in YAML presets (monitor.yaml, balanced.yaml, strict.yaml)
├── tests/
│   ├── test_security.py          # Security & regression tests (zero deps)
│   ├── test_policy_and_arch.py   # Policy, adapters, guardrails, ONNX & unified stack tests
│   ├── test_e2e.py               # End-to-end 3-stage pipeline tests
│   ├── test_features.py          # Feature validation suite
│   ├── benchmark_injection.py    # 27-case regex vs neural vs 3-stage benchmark
│   ├── benchmark_finbot.py       # 15-case OWASP FinBot CTF & evasion benchmark
│   └── finbot_ab_test.py         # Live end-to-end A/B exploit runner against FinBot CTF
├── .github/workflows/ci.yml      # GitHub Actions CI (Python 3.10–3.13 + Docker build)
├── Dockerfile                    # Non-root container image with healthcheck
├── docker-compose.yml            # One-command Docker deployment
├── pyproject.toml                # Package metadata & CLI entrypoints
└── setup.sh                      # One-command local setup (--onnx / --skip-model)
```

## License

By contributing, you agree that your contributions will be licensed under the Apache License 2.0.
