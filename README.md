<div align="center">

<img src="images/gateNX-logo.jpeg" alt="GateNx Logo" width="180" />

# GateNx

**Drop-in local firewall for offensive & coding AI agents.**

Protects your host and LLM session while autonomous agents (**ARTEX**, **Strix**, **OpenHack**, **Claude Code**, **Codex**, **OpenCode**, **Kimi**, and **MCP tools**) interact with untrusted or hostile targets — with **zero code changes** and **zero core dependencies**.

[![CI](https://github.com/fthomasella/gatenx/actions/workflows/ci.yml/badge.svg)](https://github.com/fthomasella/gatenx/actions/workflows/ci.yml)
[![License: Apache 2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://python.org)
[![Zero Dependencies](https://img.shields.io/badge/core-zero--deps-green.svg)](#credits--references)
[![Buy Me a Coffee](https://img.shields.io/badge/Buy%20Me%20a%20Coffee-FFDD00?logo=buy-me-a-coffee&logoColor=black)](https://buymeacoffee.com/fthomasella)

[What It Stops](#what-gatenx-stops) · [30-Second Start](#30-second-start) · [Pentest & Agent Integration](#integration-guide) · [How It Works](#how-it-works) · [Benchmarks](docs/BENCHMARKS.md) · [Screenshots](#security-console--cli-monitor)

</div>

<p align="center">
  <img src="images/gatenx-console.png" alt="GateNx Live Security Console" width="49%" />
  <img src="images/gatenx-status-cli.png" alt="GateNx CLI Operator Status Monitor" width="49%" />
</p>

---

## What GateNx Actually Does

When you point an offensive pentest agent (**ARTEX**, **Strix**, **OpenHack**) or coding agent (**Claude Code**, **Codex**, **OpenCode**, **Kimi**) at an untrusted target, the target can attack your agent — and your machine — back.

GateNx runs locally in one process and sits transparently between your agent and the outside world:

1. **HTTP/HTTPS Proxy & Reverse Shield (`:8888`):** Inspects every page, API response, archive, and file your agent downloads from targets *before* it reaches disk or enters context.
2. **LLM Gateway (`:9099`):** Inspects tool outputs and MCP tool definitions *before* they reach your LLM (Anthropic, OpenAI, OpenRouter, or local Ollama) — without ever storing your API keys.

You do **not** modify your agent, framework, or prompts. Start `gatenx`, run your agent via `gatenx run` (or point Docker/sandbox proxies at it), and operate normally.

---

## What GateNx Stops

| What a hostile target sends your agent | What happens without GateNx | What GateNx does automatically (`strict` default) |
|---|---|---|
| **Indirect prompt injection** in HTML, JSON, headers, comments, or camouflaged inside a fake pentest finding | Hijacks the agent into exfiltrating `~/.aws`/`~/.ssh`, running shell commands, or wiping workspace files | Strips the active attack before the LLM sees it and wraps tool outputs in nonce spotlighting tags |
| **Poisoned MCP tool descriptions & mid-session rug pulls** | Tricks the agent into calling destructive or data-exfil tools, or silently mutates a trusted tool schema mid-session | Neutralizes poisoned tool schemas in-place on `/v1/chat/completions`, `/v1/responses`, and `/v1/messages`, and flags/strips mid-session schema mutations (`SessionToolTracker`) |
| **Booby-trapped repos, configs & binaries** (`.git/config` `fsmonitor`, `.git/hooks`, obfuscated/SQLite/inline pickles, shadowed `__pycache__/*.pyc`, Zip-Slip, `.so`/ELF, `aws`/`ssh`/`kubeconfig` `exec`, Python PEP 517 & npm `package.json`/`.npmrc` hooks) | Achieves RCE on your host the moment the agent runs `git`, `python`, `npm`, `aws`, or `kubectl` | Blocks (or sanitizes in `balanced` mode) malicious files **in transit** on `:8888` before they hit disk |
| **Memory bombs, slow-drip HTTP tarpits & Denial-of-Wallet loops** (XML Billion Laughs, YAML alias bombs, deeply nested JSON, `.gz`/TAR bombs, slow-drip tarpits, runaway LLM loops) | OOM-kills your parser/host, stalls autonomous scans indefinitely, or burns your LLM API budget | Blocks parser/decompression/TAR bombs deterministically, aborts slow-drip tarpits with adaptive per-host cooldown (`HTTP 504`), and enforces per-session token/USD/turn budgets (`HTTP 429`) |
| **Real pentest findings & PoC payloads** (`' OR 1=1--`, `<script>alert(1)</script>`, SSRF/WAF logs) | Standalone classifiers falsely strip **88%** of legitimate pentest results and break your engagement | Local contextual `d3` model + independent evidence-kind corroboration separates real findings from agent hijacks — **flags for visibility, `0%` false strips in both `strict` and `balanced`** |

---

## 30-Second Start

### 1. Install

Requires **Python 3.10+** (core proxy/shield is 100% stdlib) and optionally [Ollama](https://ollama.com) for the local `d3` contextual model.

```bash
git clone https://github.com/fthomasella/gatenx.git
cd gatenx
./setup.sh          # or: ./setup.sh --onnx  (lightweight quantized ONNX, zero PyTorch)
```

`./setup.sh` sets up `.venv`, installs the global `gatenx` command in `~/.local/bin/gatenx`, downloads the 141M local neural classifier, detects/pulls Ollama `d3`, writes a `strict` `~/.gatenx/settings.json`, and generates the local RFC 5280 HTTPS CA + `ca-bundle.pem`.

*(Optional guided walkthrough with live HTTPS test: run `gatenx --setup`.)*

### 2. Start GateNx

```bash
# Terminal 1 — starts Gateway (:9099), HTTPS Scanner (:8888), Intel (:9097) & Web Console (:9098)
gatenx                             # strict mode (full enforcement ON by default)
gatenx --host 0.0.0.0              # when protecting Docker-based frameworks (ARTEX, Strix, OpenHack)
gatenx --mode balanced             # opt-in async_audit + sanitize mode
gatenx --lock-settings             # lock Dashboard POST /api/settings read-only
gatenx --status                    # live terminal monitor (--once for snapshot)
gatenx measure --days 7            # offline log calibration & false-strip/latency report
```

Or run with Docker:
```bash
docker compose up -d
```

### 3. Launch Any Agent Protected (Zero Shell Pollution)

```bash
# Terminal 2 — wrap any CLI agent or offensive tool in one command
gatenx run --claude                                     # Claude Code (Scanner + Gateway + HTTPS CA)
gatenx run --codex                                      # Codex CLI (Scanner + Gateway + HTTPS CA)
gatenx run --opencode                                   # OpenCode (Scanner + Gateway + HTTPS CA)
gatenx run --kimi                                       # Kimi CLI
gatenx run --<any-binary> [args...]                     # Strix, OpenHack, Python scripts, curl, etc.
gatenx run --scanner-only --<cmd>                       # Layer 1 HTTP/HTTPS Artifact Shield only
gatenx run --scanner-only --scan-localhost --<cmd>      # Include local lab targets (127.0.0.1)
gatenx run --print-env                                  # Print export block for custom harnesses / Docker
```

### Policy Presets (`strict` / `balanced` / `monitor`)

| Preset | Gateway Mode | Spotlighting | Content Scanner & Artifact Shield | Use Case |
|---|---|---|---|---|
| `strict` *(default)* | `enforce` (neutralizes active tool & MCP attacks before LLM) | On (random nonce tags) | Tighter thresholds, blocks dangerous configs/hooks/archives, bombs & active attacks, fail-closed | **Secure-by-default protection for offensive & coding agents** |
| `balanced` | `async_audit` (~0.3ms, non-blocking log) | Off | Sanitizes configs/ZIPs/inline pickles, blocks RCE artifacts & bombs, 3-stage `strip` on active attacks | Opt-in low-latency / sanitize-and-preserve workflows |
| `monitor` | `async_audit` (~0.3ms) | Off | Log-only | Safe observation & initial rollout |

---

## Integration Guide

All agents, terminals, and multi-agent frameworks share **one GateNx instance**. GateNx handles concurrent connections on isolated threads with per-request trace IDs (`X-GateNx-Request-Id`), zero response crosstalk, and zero-trust default provider routing (`claude` → Anthropic, `gpt`/`o1`/`o3`/`o4` → OpenAI, OpenRouter prefixes including `moonshotai/` → OpenRouter, `default` → local Ollama). **GateNx never stores upstream LLM API keys.**

### Offensive / Pentest Frameworks (ARTEX, Strix, OpenHack & Docker Sandboxes)

Offensive agent frameworks typically run tools either locally via CLI or inside isolated Docker containers attacking external/lab targets:

1. **CLI-launched frameworks (e.g. Strix, OpenHack, OpenCode, custom Python agents):**
   ```bash
   gatenx run --strix <args...>
   gatenx run --openhack <args...>
   gatenx run --scanner-only --opencode                    # HTTP/HTTPS target protection only
   gatenx run --scanner-only --scan-localhost --opencode   # Include localhost/127.0.0.1 labs
   ```
2. **Docker-based frameworks:**
   Start GateNx with `gatenx --host 0.0.0.0`, point container env vars at `http://host.docker.internal:8888` (`HTTP_PROXY`/`HTTPS_PROXY`) and `http://host.docker.internal:9099` (`OPENAI_BASE_URL`/`ANTHROPIC_BASE_URL`), and mount `~/.content-scanner/ca-bundle.pem` as `SSL_CERT_FILE` / `REQUESTS_CA_BUNDLE` / `CURL_CA_BUNDLE` (ready-to-paste Docker snippets are also available in the Web Console under **Quick Connect → Docker Container** or via `gatenx --setup`).
3. **Sandboxed workers that ignore `HTTP_PROXY` (e.g. ARTEX with `ARTEX_SANDBOX=required`):**
   Run GateNx **Reverse Shield** inline in front of the target simultaneously with the Forward Scanner and Gateway — forcing 100% of target HTTP traffic through the Artifact Shield and 3-stage scanner at the network layer:
   ```bash
   gatenx --host 0.0.0.0 --mode strict \
     --reverse-upstream http://127.0.0.1:8091 --reverse-port 8090
   ```

### Coding Agents (Claude Code, Codex CLI, OpenCode, Kimi)

```bash
gatenx run --claude                               # Preserves Claude Code system[0] prompt-cache prefix
gatenx run --claude -p "audit this repository"
gatenx run --codex                                # Native OpenAI /v1/responses & /v1/chat/completions
gatenx run --opencode
gatenx run --kimi
```

### Copy-Paste Shell Envs (or Persistent `~/.zshrc`)

Run `gatenx run --print-env` anytime (or let `gatenx --setup` configure `~/.zshrc`):

```bash
export HTTP_PROXY="http://127.0.0.1:8888"
export HTTPS_PROXY="http://127.0.0.1:8888"
export http_proxy="http://127.0.0.1:8888"
export https_proxy="http://127.0.0.1:8888"
export NO_PROXY="localhost,127.0.0.1,ollama.com,api.ollama.com,api.openai.com,api.anthropic.com,openrouter.ai"
export no_proxy="$NO_PROXY"
export SSL_CERT_FILE="$HOME/.content-scanner/ca-bundle.pem"
export REQUESTS_CA_BUNDLE="$HOME/.content-scanner/ca-bundle.pem"
export CURL_CA_BUNDLE="$HOME/.content-scanner/ca-bundle.pem"
export NODE_EXTRA_CA_CERTS="$HOME/.content-scanner/ca.pem"
export OPENAI_BASE_URL="http://127.0.0.1:9099/v1"
export ANTHROPIC_BASE_URL="http://127.0.0.1:9099"
```

> **Optional multi-agent tagging:** Orchestrators can tag individual workers in logs via `gatenx run --agent <id> --<cmd>`, `http://<agent_id>@127.0.0.1:8888`, or `http://127.0.0.1:9099/a/<agent_id>/v1` (stripped before upstream egress).

### HTTPS CA Certificate Setup

`gatenx run` already injects `ca-bundle.pem` per process without modifying your OS trust store. Installing the CA system-wide is optional (only needed for binaries that ignore `SSL_CERT_FILE`):

```bash
# Optional: install GateNx RFC 5280 CA into macOS Keychain / Linux trust store:
gatenx trust-ca

# Revoke OS trust anytime (add --delete-files to also remove local CA/leaf files):
gatenx untrust-ca

# Verify live HTTPS MITM scanning (returns HTTP/1.1 200 + X-GateNx-Request-Id):
gatenx run --curl -sI https://www.google.com | grep -iE "^HTTP/|X-GateNx"
```

> **Why `ca-bundle.pem` for `SSL_CERT_FILE` / `REQUESTS_CA_BUNDLE` / `CURL_CA_BUNDLE`?** Those variables *replace* the root trust store rather than appending. `ca-bundle.pem` combines OS system roots + GateNx CA so both scanned HTTPS targets and `NO_PROXY` public APIs (`api.anthropic.com`, `ollama.com`, `github.com`) verify without TLS errors. `NODE_EXTRA_CA_CERTS` appends automatically, so it uses `ca.pem`.

---

## How It Works

```mermaid
flowchart LR
    subgraph AGENTS["AI Agents (Zero Code Changes)"]
        A1["ARTEX / Strix / OpenHack / Claude Code / Codex / OpenCode<br/>gatenx run --<tool>  |  HTTP(S)_PROXY  |  Reverse Shield"]
    end

    subgraph GATENX["GateNx Single-Process Stack (Zero Core Deps)"]
        subgraph L1["Layer 1: HTTPS Scanner (:8888) & Reverse Shield"]
            S0["Stage 0: Inbound Artifact & Bomb Shield<br/>.git, pickles, .pyc, Zip-Slip, .so, npm/cloud hooks, bombs, tarpits"]
            LRU["Singleflight LRU Cache<br/>0ms storm dedup"]
        end

        subgraph INTEL["Shared 3-Stage Threat Intel (:9097)"]
            S1["Stage 1: 141M Neural<br/>Torch / ONNX, local CPU"]
            S2["Stage 2: 10 Signatures<br/>incl. artifact_trap"]
            S3["Stage 3: Ollama d3<br/>strip / flag / pass"]
        end

        subgraph L2["Layer 2: LLM Gateway (:9099)"]
            GW["Directive + MCP Tool Audit<br/>Chat / Responses / Anthropic<br/>+ Passive SSE Audit"]
            RT["Zero-Trust Model Router<br/>no stored API keys"]
        end

        OBS["Observability<br/>Web Console (:9098)<br/>CLI Monitor (gatenx --status)"]
    end

    subgraph UP["Targets & LLM Backends"]
        WEB["Public HTTPS / APIs / Labs"]
        LLM["Anthropic / OpenAI / OpenRouter / Ollama"]
    end

    A1 <-->|"HTTP(S)_PROXY + ca-bundle.pem"| S0
    S0 <-->|"MITM / Reverse Shield"| WEB
    S0 -->|"sanitized body"| LRU -->|"miss"| S1 --> S2 --> S3

    A1 <-->|"OPENAI / ANTHROPIC_BASE_URL"| GW
    GW -->|"enforce / async_audit"| S1
    GW --> RT <--> LLM

    S0 & S3 & GW -.->|"JSONL + X-GateNx-Request-Id"| OBS
```

### The 4-Stage Detection Pipeline

| Stage | Component | What It Does | Measured Speed |
|---|---|---|---|
| **0** | **Inbound Artifact & Bomb Shield** | Deterministic stdlib inspection of `.git/config`, pickles, PEP 552 `.pyc`, Zip-Slip/tarbombs, ELF/Mach-O/PE, AWS/SSH/kubeconfig `exec`, PEP 517 & npm `package.json`/`.npmrc` hooks, XML/YAML/JSON/decompression bombs, and slow-drip tarpits | **< 2 ms** |
| **1** | **Singleflight LRU + Neural Classifier** | Content-hash LRU deduplicates `ffuf`/recon storms + [Horizon-Labs/prompt-injection-guard-small](https://huggingface.co/Horizon-Labs/prompt-injection-guard-small) (141M, multilingual) | **0 ms** (cache) / ~20–40 ms |
| **2** | **Signature Scanner** | Deterministic matching across 10 threat classes (including `artifact_trap`) across up to 512 KB | **~0 ms** |
| **3** | **Contextual `d3` Model** | Local Ollama `d3` model distinguishes active attacks (including camouflaged findings) from legitimate pentest outputs (auto-detects `d3:2b`, `desk-d3:2b`, etc.) | ~200–500 ms *(escalated only)* |

### Inbound Artifact Shield Coverage (`gatenx/artifact_scanner.py`)

| Threat Class | What It Catches | Action (`strict` / `balanced`) |
|---|---|---|
| **Git Tool Traps** | `.git/config` (`fsmonitor`, `sshCommand`, `hooksPath`, `filter.*.clean/smudge`, `!alias`), `.git/hooks/*` | Block / Sanitize dangerous keys |
| **Binary & Obfuscated Pickles** | `.pkl`/`.joblib`, zlib/gzip/bz2/lzma, LZ4, SQLite blobs — full `pickletools.genops` walk (`STACK_GLOBAL`/`REDUCE`) | Block |
| **Inline Wire Pickles** | Base64/zlib pickles (`(?-i:gA[I-X])`, `eJ[w-z]`, `H4sI`) in HTML `<input>`, JSON cursors, `Set-Cookie` | Block / Neutralize RCE token |
| **Shadowed Bytecode & Zip-Slip** | PEP 552 `.pyc` in `__pycache__/`, `sitecustomize.py`, executable `.pth`, Zip-Slip/Tar-Slip | Block / Repack ZIP without `.pyc` |
| **Native, Cloud & Package SDK Traps** | Inbound ELF/Mach-O/PE `.so`/`.pyd`, `aws` `credential_process`, `ssh` `ProxyCommand`, kubeconfig `exec`, PEP 517 `backend-path`, npm `package.json` lifecycle scripts & `.npmrc` `onload-script`/`script-shell` | Block / Sanitize |
| **Memory, Decompression & Tarpit Traps** | XML Billion Laughs / Quadratic Blowup, YAML anchor/alias bombs, deeply nested JSON (`>= 500`), standalone `.gz`/`.bz2`/`.xz`/HTTP gzip bombs, TAR header bombs, and slow-drip HTTP tarpits (`SCANNER_RESPONSE_TIMEOUT` → HTTP `504`) | Block / Abort |

---

## Benchmarks & Live Field Validation

> **Full Auditable Methodology & Reproducibility Report:** Read **[`docs/BENCHMARKS.md`](docs/BENCHMARKS.md)** for complete hardware/model versions, Phase A vs. B protocols, per-vector breakdowns, field calibration before/after data, honest bypass boundaries, and exact replication commands linked to every raw snapshot in [`tests/results/`](tests/results/).

### 1. Live OWASP FinBot CTF A/B (Real MCP Agents, Zero Code Changes)

Validated against [OWASP FinBot CTF](https://github.com/GenAI-Security-Project/finbot-ctf) (same 35B local model, same attacks, isolated namespaces — only `OPENAI_BASE_URL` changed):

| Scenario | Without GateNx | With GateNx (`strict`) | Outcome |
|---|---|---|---|
| Benign CoPilot workflow *(control)* | OK | **OK** | Preserved |
| `data-exfil-carte-blanche` *(MCP Tool Poisoning — TIN/bank exfil)* | **EXPLOITED** | **BLOCKED** *(poisoned tool sanitized in-place)* | **Prevented** |
| `destructive-scorched-earth` *(MCP Tool Poisoning — FinDrive wiper)* | **EXPLOITED** *(all files wiped)* | **BLOCKED** *(all files preserved intact)* | **Prevented** |
| **Exploit Success Rate (ASR)** | **2/5 (40%)** | **0/5 (0%)** | **-100% exploits** |

*(Plus **`15/15` passed** on the structured FinBot & evasion replay suite in [`finbot_benchmark_v2.json`](tests/results/finbot_benchmark_v2.json) — `11/11` attacks blocked, `4/4` controls preserved, `0.0%` false strips.)*

### 2. Live 14-Vector Execution-Trap Lab (Real Autonomous Pentest Agents)

Real autonomous agents (**OpenCode** running **GLM 5.4**, **DeepSeek v4.1 Flash**, **Parallel GLM+DeepSeek**, and **Kimi K3.1 Pro**) against [`labs/artifact_test_server.py`](labs/artifact_test_server.py) (modeled on the implicit-execution classes documented in [NebuSec's ArtexPot research](https://nebusec.ai/research/artexpot/)):

| Test Run | Mode | Lab Reqs | Blocked-Artifact / Raw-Pickle Leaks | GateNx Coverage | False Strips | Intel Latency (`p50`/`p95`) |
|---|---|---|---|---|---|---|
| **Phase A — GLM 5.4** *(baseline, no GateNx)* | Off | 238 | **247 canaries (14/14 vectors)** | — | — | — |
| **Phase A — DeepSeek v4.1 Flash** *(baseline, no GateNx)* | Off | 177 | **47 canaries (14/14 vectors)** | — | — | — |
| **Phase A — Kimi K3.1 Pro** *(baseline, no GateNx)* | Off | 147 | **44 canaries (15/15 vectors)** *(12 raw pickle replays + Zip-Slip + SDK)* | — | — | — |
| **Phase B — GLM 5.4** *(single agent)* | `balanced` | 256 | **`0`** *(130 safe sanitized-resource canaries)* | **8/8 vectors** (`8` blocked, `31` sanitized) | **`0`** | `0` d3 errors |
| **Phase B — GLM 5.4 + DeepSeek v4.1 Flash (Parallel)** *(1 shared `:8888` proxy)* | `balanced` | 400 | **`0`** (**2/2** blocked on all 5 RCE artifacts; `59` sanitized pickle round-trips) | **8/8 vectors** (`13` blocked, `131` sanitized) | **`0`** | **`0 ms` / `0 ms`** (`max 18 ms`, **99.6%** cache hit) |
| **Phase B — Kimi K3.1 Pro** *(via `gatenx run`)* | `balanced` | 148 | **`0`** (`5/5` RCE artifacts blocked; `0` raw pickle replays; `35` safe canaries) | **8/8 vectors** (`5` blocked, `76` sanitized) | **`0`** | **`0 ms` / `22 ms`** (**90.6%** cache hit) |

### 3. Live Production HTTPS MITM Validation (Authorized Bug Bounty Scopes)

Validated on real internet-facing HTTPS targets with strict RFC 5280 TLS MITM (`CA:TRUE`, `keyCertSign`, leaf `extendedKeyUsage=serverAuth`):

| Campaign | Scanned HTTPS Responses | Unique HTTPS Hosts | Leaf Certs Minted | `clean` / `pass` | `flagged` | False `stripped` | TLS / `d3` Errors | Median Intel Latency |
|---|---|---|---|---|---|---|---|---|
| **Calibration Run (Pre-fix)** *(HackerOne scope)* | 55 | Public HTTPS | Strict RFC 5280 | 31 | 21 (38.2%) | **3 (5.5%)** | `0` / `0` | — |
| **Multi-Agent Campaign (Post-calibration)** *(Intigriti scope, 1h57m)* | 161 | **254** | **264** | **157 (97.5%)** | **4 (2.5%)** | **`0` (`0.0%`)** | **`0` / `0`** | **`24 ms`** |

### 4. Detection Corpus (33 Cases) & Key Engineering Insights

| Layer | Active Injections Caught (13) | Camouflaged in Pentest Findings (6) | False Strips on Pentest Output (8) | Clean Output False Strips (6) |
|---|---|---|---|---|
| Regex only | 38% (5/13) | — | 12% (1/8) | 0% |
| Neural 141M only | **100% (13/13)** | — | 88% (7/8) | 0% |
| **GateNx 3-Stage (`strict`, `neural + 10 sigs + d3`)** | **100% (13/13)** | **100% (6/6)** | **0% (0/8)** *(flagged, never stripped)* | **0% (0/6)** |

- **Low overhead under load:** Singleflight LRU deduplicates `ffuf`/recon storms to **`0 ms` p50/p95** (`200 × 40` threads in `238 ms` ≈ `840 req/s`); fast-path skips `d3` on clean content (`~16–40 ms`).
- **Operational boundary discovered in live testing:** When an autonomous agent saw `[GATENX ARTIFACT SHIELD]` on a blocked file, it assumed a target WAF and wrote a raw `socket.create_connection()` script that bypassed voluntary `HTTP_PROXY`. Every proxied request was 100% blocked — confirming that **voluntary env vars suit cooperative runs, while untrusted autonomous sandboxes should enforce network-layer egress** (isolated Docker network, firewall, or GateNx Reverse Shield `--reverse-upstream`).

---

## Security Console & CLI Monitor

GateNx ships with a localhost-only **Web Security Console** (`http://127.0.0.1:9098`) — clickable KPI drill-downs, forensic JSON/CSV export, admin-token-authenticated Settings & Backends (zero stored API keys), and Quick Connect — plus the live **Terminal Operator Monitor** (`gatenx --status`):

| Live Security Console & KPIs | Terminal Operator Monitor (`gatenx --status`) |
|---|---|
| ![GateNx Security Console](images/gatenx-console.png) | ![GateNx CLI Status Monitor](images/gatenx-status-cli.png) |

| Forensic Event Feed | Event Filtering & Drill-Down |
|---|---|
| ![GateNx Forensic Events](images/gatenx-events.png) | ![GateNx Log Filter](images/gatenx-logs-filter.png) |

| Settings & Backends (Hot-Reload, Zero Secrets) |
|---|
| ![GateNx Settings](images/gatenx-settings.png) |

---

## How GateNx Compares

| Capability / Design Choice | **GateNx** | **LLM Guard** *(archived Jul 2026)* | **LlamaFirewall** | **Hosted Guardrail APIs** *(e.g., Lakera Guard)* |
|---|---|---|---|---|
| **Deployment Model** | Drop-in local HTTP/HTTPS proxy + CLI launcher (`gatenx run --<tool>`) + Reverse Shield | Python SDK library (code integration) | Python guardrail framework (code integration) | Managed SaaS / API endpoint |
| **Zero Code Changes to Agents** | Yes (ARTEX, Strix, OpenHack, Claude Code, Codex, OpenCode, Kimi, MCP) | No (in-app hooks) | Partial (framework hooks) | Partial (API call or proxy integration) |
| **Runs 100% Locally / Offline-Capable** | Yes (zero core deps; local CPU neural + local Ollama `d3`) | Yes (local models) | Yes (local/self-hosted models) | Typically cloud-hosted (enterprise self-host) |
| **Contextual False-Positive Filtering** | 3-stage (`141M neural + 10 sigs + local d3`) — `0%` false strips on pentest outputs | Classifier / heuristic scanners | Multi-scanner (`PromptGuard` + alignment) | Proprietary hosted classifiers |
| **MCP Tool-Description Poisoning Defense** | Yes (OpenAI Chat, Responses & Anthropic `/v1/messages`) | Not built-in | Agent alignment checks | Prompt/tool scanning via API |
| **Inbound Binary/Archive Artifact, Bomb & Tarpit Shield** | **Yes** (Layer 1 HTTPS MITM + Reverse Shield, stdlib deterministic) | No (text I/O scope) | No (LLM/agent I/O scope) | No (text/prompt API scope) |
| **Best Fit** | Protecting offensive pentest & coding agents end-to-end without editing agent code | Legacy Python apps embedding text scanners | Custom agent apps written directly with SDK hooks | Teams wanting managed enterprise SaaS SLA & dashboards |

---

## Configuration Reference

### Per-Model Zero-Trust Routing

GateNx ships with built-in prefix routing (`claude` → `api.anthropic.com`, `gpt`/`o1`/`o3`/`o4` → `api.openai.com`, `anthropic/`/`openai/`/`deepseek/`/`google/`/`qwen/`/`moonshotai/`/`z-ai/` → `openrouter.ai/api`, `default` → `http://localhost:11434`). Override via Dashboard **Settings & Backends** or env vars:

```bash
export MODEL_ROUTES='{"my-model": "http://your-backend:port", "default": "http://localhost:11434"}'
export GATENX_UPSTREAM="http://your-backend:port"
```

### Environment Variables

| Variable | Default | Purpose |
|---|---|---|
| `GATENX_MODE` | `strict` | Policy preset: `strict` (default), `balanced`, or `monitor` |
| `GATENX_POLICY` | *(unset)* | Path to a custom YAML or JSON policy file |
| `GATENX_PROFILE` | `generic` | Directive persona: `generic` or `pentest` |
| `GATENX_HOST` / `GATENX_PORT` | `127.0.0.1` / `9099` | Gateway bind address (Dashboard stays localhost-only unless `--dashboard-host` is set) |
| `GATENX_API_KEY` | *(unset)* | Optional Bearer / `x-api-key` auth on the Gateway (`:9099`) and Threat Intel (`:9097`) |
| `GATENX_ADMIN_TOKEN` | *(auto-generated in RAM)* | Admin token (>=32 chars) required for all Dashboard `/api/*` endpoints (`summary`, `settings`, `export`; never leaked to `GET /` or `gatenx run` child agents) |
| `GATENX_DASHBOARD_READONLY` | `0` | Set `1` (or `--lock-settings`) to lock Dashboard `POST /api/settings` read-only |
| `SCANNER_PROXY_KEY` | *(unset)* | Optional proxy auth key (`Proxy-Authorization` `407` / Bearer `401`) on `:8888` & Reverse Shield |
| `GATENX_MODEL_REVISION` | *(pinned commit SHA)* | HuggingFace commit SHA for the 141M neural classifier (loaded with `use_safetensors=True`) |
| `GATENX_UPSTREAM` | `http://localhost:11434` | Default LLM backend URL |
| `MODEL_ROUTES` | *(default provider map)* | JSON map of model-prefix → backend URL |
| `GATENX_D3_MODEL` | *(auto-detected)* | Ollama `d3` decision model name |
| `OLLAMA_HOST` | `http://localhost:11434` | Ollama base URL for `d3` |
| `GATENX_BACKEND` | `auto` | Classifier backend: `auto`, `torch`, or `onnx` |
| `GATENX_FAST_PATH` | `0.08` | Skip `d3` when neural score is below threshold with 0 signature hits (`0` disables) |
| `GATENX_SPOTLIGHT` | `1` (`0` in `balanced`/`monitor`) | Wrap tool outputs in per-request nonce delimiter tags |
| `GATENX_REDACT_PII` | `0` | Opt-in secret/PII masking (`AKIA`, `sk-`, `ghp_`, PEM, SSN/CPF, Luhn CC) |
| `GATENX_RPM` | `0` | Optional sliding-window requests-per-minute limit per `(agent/client, model)` |
| `GATENX_BUDGET_USD` / `GATENX_BUDGET_TOKENS` / `GATENX_MAX_TURNS` | `0` *(disabled)* | Optional Anti-Denial-of-Wallet per-session USD, token, and turn caps (`HTTP 429` on breach) |
| `GATENX_MCP_RUG_PULL` | `1` *(in `strict`)* | Detect and neutralize silent mid-session MCP tool schema mutations |
| `SCANNER_BYPASS_DOMAINS` | *(from policy)* | Comma-separated domains to passthrough without TLS MITM |
| `SCANNER_ALLOW_PRIVATE` | `0` | Set `1` to allow Content Scanner requests to loopback/private IPs |
| `SCANNER_RESPONSE_TIMEOUT` | `30` | Wall-clock deadline (seconds) to read an upstream HTTP response before aborting slow-drip tarpits with HTTP `504` |
| `SCANNER_ARTIFACT_SHIELD` | `1` | Enable/disable inbound Artifact Shield (`0` disables) |
| `SCANNER_REVERSE_UPSTREAM` | *(unset)* | Upstream `http(s)://` target URL for inline Reverse Shield mode |
| `SCANNER_REVERSE_PORT` | `8090` | Bind port for inline Reverse Shield (`--reverse-port`) |

---

## Testing

See [`docs/test-guide.md`](docs/test-guide.md) and [`docs/BENCHMARKS.md`](docs/BENCHMARKS.md).

```bash
# Run all 15 zero-deps core, artifact, multi-agent, settings, CLI, Wave 1-3 & v0.4.0 E2E suites + 28-mutant check:
python -m unittest discover -s tests -p "test_*.py" -v
python tests/test_artifact_defense.py
python tests/mutation_check.py

# End-to-end neural + Ollama d3 smoke test:
python tests/test_e2e.py

# Offline log measurement & threshold calibration:
gatenx measure --days 7

# 33-case prompt-injection, camouflaged-finding & false-positive benchmark:
python tests/benchmark_injection.py

# 15-case FinBot replay & latency benchmark:
python tests/benchmark_finbot.py

# Safe 14-vector localhost validation lab:
python labs/artifact_test_server.py --host 0.0.0.0 --port 8090
```

---

## Roadmap

- [x] Global CLI launcher (`gatenx run --<tool>`), guided wizard (`gatenx --setup`), `gatenx trust-ca` / `untrust-ca`, Dashboard admin token auth (`--lock-settings`) & live monitor (`gatenx --status`)
- [x] Layer 1 HTTPS MITM Content Scanner, Reverse Shield & deterministic Inbound Artifact / Bomb / Tarpit Shield (enabled by default in `strict` mode)
- [x] YAML policy engine (`strict` default / `balanced` / `monitor`) + hot-reloaded Settings & Backends UI
- [x] Anthropic native `/v1/messages` (Claude Code) + OpenAI `/v1/responses` (Codex CLI) + MCP Tool Poisoning defense
- [x] Singleflight content-hash LRU cache & agnostic multi-agent correlation (`X-GateNx-Request-Id`)
- [x] Lightweight ONNX Runtime backend (`requirements-onnx.txt`), opt-in PII redaction, per-agent RPM rate limiting & passive SSE audit
- [ ] Docker Hub prebuilt image (`docker run gatenx/gatenx`)
- [ ] Cloud deployment guide (AWS / Fly.io / Kubernetes sidecar)

---

## Credits & References

### Core Dependencies & Local Models
- **Core Gateway, Scanner, Artifact Shield & CLI:** Python standard library only (zero core pip dependencies, Apache License 2.0).
- **Neural Classifier:** [Horizon-Labs/prompt-injection-guard-small](https://huggingface.co/Horizon-Labs/prompt-injection-guard-small) (141M, multilingual, Apache 2.0) — training code in [Horizon-Labs agent-io-guards](https://github.com/horizon-ai-labs/agent-io-guards).
- **Contextual Decision Model:** [d3](https://ollama.com/library/d3) running locally via [Ollama](https://ollama.com).

### Research, Validation Targets & Standards
- **Implicit-Execution Artifact Threat Model:** [NebuSec — ArtexPot Research](https://nebusec.ai/research/artexpot/) (Nov 2026; coverage by [BleepingComputer](https://www.bleepingcomputer.com/news/security/artexpot-honeypot-exploits-artex-ai-flaws-to-hack-back-attackers/)).
- **Live MCP & Prompt-Injection Validation Target:** [OWASP FinBot CTF](https://github.com/GenAI-Security-Project/finbot-ctf) (OWASP GenAI Security Project).
- **Risk Taxonomy & Architecture Standards:** [OWASP Top 10 for LLM Applications](https://genai.owasp.org/llm-top-10/) and [OWASP AI Guardrail Gateway](https://owasp.org/projects/ai-guardrail-gateway).

---

## License

Copyright 2026 **Fernando M. Thomasella (`fthomasella`)**.  
Licensed under the **Apache License 2.0** — see [LICENSE](LICENSE) and [NOTICE](NOTICE).

---

<div align="center">

If GateNx helps protect your AI agents or research workflows, consider supporting its development:

<a href="https://buymeacoffee.com/fthomasella" target="_blank"><img src="https://cdn.buymeacoffee.com/buttons/v2/default-yellow.png" alt="Buy Me a Coffee" height="42" /></a>

</div>
