---
description: Mandatory engineering and security rules for GateNx development (always-on).
---

# GateNx Engineering & Security Rules

GateNx is a security boundary protecting autonomous AI agents and operator hosts.
Every change to `gatenx/` MUST comply with [THREAT-MODEL.md](THREAT-MODEL.md) and every rule below **before** committing.

---

## 1. Zero-ReDoS & Linear-Time Guarantee (CWE-1333 / CWE-407)

- **No backtracking regexes:** Never write adjacent or overlapping quantifiers (e.g., `^[ \t]*[^\n#]*`, `[ \t]+[ \t]*`, `\S+[^\n]{0,N}`, `[\s\S]*` before bounded quantifiers). Prefer a small linear `O(n)` state-machine or line-by-line parser over a complex regex.
- **No `O(N^2)` loops:** Never call `.search(full_doc)`, `.lower()`, or `rfind("\n")`/prefix slicing over the full document inside a loop (`for m in rx.finditer(text):` or `while`). Hoist loop-invariant work outside the loop or use a single forward pass.
- **Mandatory adversarial timing test:** Every new regex or parser MUST include a regression test verifying `< 500 ms` on pathological inputs (`" " * 50_000`, `"tok>" * 4000`, `"tok " * 30_000`, etc.) AND must pass `python tests/security_lint.py`.

## 2. Fail-Closed Bounds — Never Silently Truncate Security Inspection

- **No silent slice caps:** Never use `items[:64]`, `args[:32]`, `servers[:32]`, `max_calls=64`, or `deque(maxlen=4096)` to silently skip remaining items in a security inspector or budget tracker.
- **Required pattern on overflow:**
  - In artifact/config inspectors: fail closed with a `critical`, `unsanitizable=True` finding when counts or sizes exceed inspection limits.
  - In text/archive bridges: use priority-aware buckets (`P1` instructions > `P2` build/config > `P3` source), capture head+tail on oversized members, and propagate `truncated=True` so `intel.py` never returns a silent fast-path `pass`.
  - In sliding-window counters: use fixed-size time-slice buckets (e.g. 1-minute slots) instead of entry-capped deques.

## 3. Independent Security Checks — Never Chain With `elif` or `or`

- Never chain two independent security inspections with `if ... elif` or truthy `a or b or c` short-circuiting (e.g., Stage 1b body scan vs. Stage 1c archive text scan; `.claude/settings.json` `env` vs. MCP settings; `mcpServers` vs. `servers` vs. `mcp`).
- Every independent check MUST execute unless an earlier stage already hard-blocked the request/response.

## 4. Canonicalize & Decode Before Inspecting or Metering (Check-vs-Use Parity)

- **Decompress first:** Always validate and decompress `Content-Encoding` (`gzip`/`deflate`) **before** token-budget metering, routing, or content inspection.
- **Unwrap & parse before matching:**
  - Unwrap POSIX backslash-newline continuations (`\\\r?\n` -> `""`) before scanning shell/Make/pip/build files.
  - Strip comments quote-aware before scanning CMake/JSONC/Justfile.
  - Parse structured configs via stdlib (`json.loads`, `tomllib.loads`, `configparser`, `ast.parse`) so `\uXXXX` escapes and multiline syntax cannot evade raw regexes — and ALWAYS provide a fail-closed/regex fallback on parse failure.
  - Apply `normalize_for_scan()` before text/instruction detectors and include `sorted(evasion_markers)` in any verdict cache key.
- **Full enforcement set:** Pass the untruncated set of mutated/flagged identifiers to enforcement logic; truncate (`[:20]`) only in log fields.

## 5. Immutable Baselines, Fail-Closed State & Cross-Tenant Isolation

- **Immutable baselines:** Never overwrite a Turn-1 security baseline (such as `SessionToolTracker`) with a mutated payload detected mid-session; mutated items must remain escalated on every subsequent turn.
- **No active-victim LRU eviction:** Rate limiters and budget guards MUST prune expired entries first (throttled `>= 1s`), enforce per-IP prefix caps (`rsplit(":", 1)[0]`), peek BOTH session and IP before consuming either, and fail closed (`429`) when saturated.
- **No unknown-route bucket allocation:** Reject unrecognized routes before allocating per-session state.
- **Constant-time UTF-8 auth:** Always use `gatenx.config.safe_compare_secret()` (never raw `hmac.compare_digest` on `str`).
- **Canonical IP checks:** Classify loopback/private/unspecified IPs via `ipaddress` (including IPv4-mapped IPv6), never literal string comparisons alone.

## 6. Exit-Path Symmetry & Header/Secret Hygiene

- **Blocked responses:** Every blocked response in `scanner.py` (Stage 0, Stage 1b, Stage 1c, decompression bomb, tarpit) MUST replace headers via `_minimal_blocked_headers()` so `Set-Cookie` and attacker headers never leak.
- **Timeout telemetry:** Record `HostHealthTracker(..., timed_out=True)` on **all** timeout exit paths (2xx, 4xx/5xx `HTTPError`, slow headers, slow connect).
- **Zero credential leakage:** Strip `GATENX_API_KEY`, `Cookie`, and mismatched provider keys across BOTH `Authorization` and `x-api-key` using strict per-provider host allowlists. Never log raw secrets or unredacted URL queries.
- **Bounded file/stream I/O:** Never iterate `for line in f:` on untrusted/log files — always use bounded `f.readline(_MAX_LINE_BYTES + 1)` with chunked draining.

## 7. Core Architecture & Hygiene Invariants

- **Zero core dependencies:** All runtime modules under `gatenx/` MUST remain 100% Python 3.10+ stdlib. Optional ML packages (`torch`, `transformers`, `onnxruntime`, `numpy`) are allowed ONLY lazy-loaded inside `gatenx/classifier.py`.
- **Passive outbound audit:** Never block outbound agent tool calls/PoCs in `ResponseAuditor`; keep response auditing passive (alert-only) with full bounded head+tail buffers.
- **Private files:** Never stage or commit `security/`, `images/security/`, local paths, API keys, or private audit report filenames.

## 8. Mandatory Pre-Commit Verification Gate

Before committing **any** change to `gatenx/`, run and pass ALL of the following:

1. **Static security linter & ReDoS fuzzer:**
   `python tests/security_lint.py`
2. **Full zero-dependency unit, regression & live proxy/gateway E2E suites:**
   `python -m unittest discover -s tests -p "test_*.py"`
   `python tests/test_artifact_defense.py`
3. **Security-gate mutation check (100% kill rate required):**
   `python tests/mutation_check.py`
   *(Every new security gate or detector MUST add at least one mutant to `tests/mutation_check.py` and both true-positive + true-negative + bypass tests.)*
4. **Independent security diff review (Cloudflare `diff-review` standard):**
   For any security-sensitive change in `gatenx/`, perform a dedicated read-only diff review against [THREAT-MODEL.md](THREAT-MODEL.md) targeting `0` blocking findings (`severity >= medium`).
5. **Live detection regression check (whenever `gatenx/intel.py` changes):**
   Verify `tests/test_e2e.py`, the 33-case injection/camouflage/pentest corpus (`0/8` false strips in `strict`), and the 15-case FinBot `strict` suite (`15/15`).
6. **Threat-model sync:** Update [THREAT-MODEL.md](THREAT-MODEL.md) whenever a new module, entry point, invariant, or defense stage is added.
