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

## Running Tests

```bash
make security     # 31 security & regression tests (zero deps)
make policy       # 21 policy, protocol adapter, guardrail & stack tests (zero deps)
make e2e          # 11 end-to-end pipeline tests (neural + d3)
make features     # 14 feature validation checks
make test         # runs all of the above
make benchmark    # regex vs neural vs full 3-stage benchmark (27 cases)
```

## Engineering Guidelines

- **Keep the core stdlib-only:** `gatenx/gateway.py`, `adapters.py`, `config.py`, `policy.py`, `guardrails.py`, `http_pool.py`, `dashboard.py`, and `status.py` must NOT import third-party packages.
- **Optional ML dependencies** (`transformers`, `torch`, `onnxruntime`, `optimum`) belong only in `gatenx/classifier.py` (lazy-loaded).
- **Never block legitimate agent outbound work:** defenses focus on inbound untrusted data (web pages, tool outputs, MCP tool descriptions); outbound response auditing must stay passive.
- **Test both sides:** every new signature or detection rule must include both a true-positive and a true-negative test case.
- **Keep the repo clean:** never commit internal IPs, local paths, API keys, or private framework names.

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
