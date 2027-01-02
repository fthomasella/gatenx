#!/usr/bin/env bash
# GateNx — One-command setup.
#
# What this does:
#   1. Creates a Python virtual environment and installs the `gatenx` CLI (zero core deps)
#   2. Installs optional neural classifier dependencies (PyTorch or lightweight ONNX)
#   3. Downloads the HuggingFace model (~600MB PyTorch / ~300MB ONNX, one time)
#   4. Auto-detects (or pulls) the Ollama d3 decision model & writes strict settings.json
#   5. Generates the RFC 5280 HTTPS Scanner CA certificate (~/.content-scanner/ca.pem)
#   6. Runs all GateNx security, artifact, multi-agent & architecture test suites
#
# Usage:
#   ./setup.sh                    # full setup (PyTorch backend)
#   ./setup.sh --onnx             # lightweight setup (quantized ONNX Runtime, zero PyTorch)
#   ./setup.sh --skip-model       # core stdlib-only setup (regex + directive mode)
#   ./setup.sh --skip-tests       # skip the test suite

set -euo pipefail

# Anchor CWD to the repository containing setup.sh so invoking from an untrusted directory
# cannot activate a foreign .venv or execute a foreign pyproject.toml (F-ce55d4f154).
SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

GREEN='\033[92m'
YELLOW='\033[93m'
RED='\033[91m'
CYAN='\033[96m'
RESET='\033[0m'

SKIP_MODEL=false
SKIP_TESTS=false
USE_ONNX=false
for arg in "$@"; do
  case "$arg" in
    --skip-model)  SKIP_MODEL=true ;;
    --skip-tests)  SKIP_TESTS=true ;;
    --onnx)        USE_ONNX=true ;;
    -h|--help)
      sed -n '2,16p' "$0" | sed 's/^# \{0,1\}//'
      exit 0
      ;;
  esac
done

info()  { echo -e "  ${CYAN}ℹ${RESET} $*"; }
ok()    { echo -e "  ${GREEN}✓${RESET} $*"; }
warn()  { echo -e "  ${YELLOW}⚠${RESET} $*"; }
fail()  { echo -e "  ${RED}✗${RESET} $*"; exit 1; }

echo ""
echo "=========================================="
echo "  GateNx Setup"
echo "  Zero-trust prompt-injection & MCP security gateway"
echo "=========================================="
echo ""

# ── 1. Python check ──────────────────────────────────────────────────
info "Checking Python..."
if ! command -v python3 &>/dev/null; then
  fail "Python 3.10+ is required. Install it from https://python.org"
fi
PY_VER=$(python3 -c 'import sys; print(f"{sys.version_info.major}.{sys.version_info.minor}")')
PY_MAJOR=$(python3 -c 'import sys; print(sys.version_info.major)')
PY_MINOR=$(python3 -c 'import sys; print(sys.version_info.minor)')
if [ "$PY_MAJOR" -lt 3 ] || { [ "$PY_MAJOR" -eq 3 ] && [ "$PY_MINOR" -lt 10 ]; }; then
  fail "Python 3.10+ required (found $PY_VER). Install from https://python.org"
fi
ok "Python $PY_VER"

# ── 2. Virtual environment ───────────────────────────────────────────
info "Preparing virtual environment..."
if [ -d ".venv" ]; then
  warn "Virtual environment already exists (reusing .venv)"
else
  python3 -m venv .venv
fi
# shellcheck disable=SC1091
source .venv/bin/activate
ok "Virtual environment active"

# ── 3. Install core package (stdlib-only, zero dependencies) ─────────
info "Installing GateNx CLI (stdlib-only core, zero dependencies)..."
pip install -q --require-hashes --only-binary=:all: -r requirements-build.txt 2>/dev/null || true
pip install -q --no-deps --no-build-isolation -e . 2>/dev/null || warn "Editable install skipped (you can still run: python -m gatenx)"
if [ -x "$(pwd)/.venv/bin/gatenx" ]; then
  mkdir -p "$HOME/.local/bin"
  ln -sf "$(pwd)/.venv/bin/gatenx" "$HOME/.local/bin/gatenx"
  ok "Core CLI installed -> $HOME/.local/bin/gatenx"
else
  ok "Core gateway ready"
fi

# ── 4. Optional: neural classifier support ───────────────────────────
if [ "$SKIP_MODEL" = false ]; then
  if [ "$USE_ONNX" = true ]; then
    info "Installing lightweight ONNX Runtime backend (~330MB, zero PyTorch)..."
    pip install -q --only-binary=:all: -r requirements-onnx.txt
    ok "Installed: onnxruntime + transformers + huggingface_hub (zero PyTorch)"
    MODEL_SIZE_HINT="~300MB quantized ONNX"
    SETUP_BACKEND="onnx"
  else
    info "Installing optional PyTorch backend (~2GB — use ./setup.sh --onnx for lightweight zero-PyTorch)..."
    pip install -q --only-binary=:all: -r requirements.txt
    ok "Installed: transformers + torch"
    MODEL_SIZE_HINT="~600MB"
    SETUP_BACKEND="torch"
  fi

  # ── 5. Pre-download HuggingFace model ──────────────────────────────
  info "Downloading neural classifier (Horizon-Labs/prompt-injection-guard-small, $MODEL_SIZE_HINT)..."
  info "  Model:   https://huggingface.co/Horizon-Labs/prompt-injection-guard-small"
  info "  License: Apache 2.0"
  GATENX_BACKEND="$SETUP_BACKEND" python3 -c "
from gatenx.classifier import get_shared_classifier, classify_chunk, active_backend, last_error
clf = get_shared_classifier()
if clf is None:
    raise SystemExit(f'Failed to load classifier: {last_error()}')
score = classify_chunk('This is a benign connectivity check.', clf=clf)
print(f'  Model loaded via {active_backend()} backend (benign score={score:.3f})')
"
  ok "Neural classifier ready"
else
  warn "Skipping neural classifier — gateway will run in directive + regex mode"
fi

# ── 6. Ollama check & automatic d3 model detection ───────────────────
echo ""
info "Checking Ollama (optional d3 contextual decision model)..."
DETECTED_D3=""
# Pinned SHA-256 manifest digest for upstream d3:2b (override via GATENX_D3_DIGEST or GATENX_D3_ALLOW_UNPINNED=1)
D3_2B_PINNED_DIGEST="${GATENX_D3_DIGEST:-e1b3991aa4806936d30a6d624b234aca3f99ba89d61d6d3a17ee81739f94dafa}"
PULLED_D3=false
if ! command -v ollama &>/dev/null; then
  warn "Ollama not found. Install it from https://ollama.com"
  warn "  Without Ollama, neural classifier + 10-class signatures + Artifact Shield still work."
else
  ok "Ollama installed"
  DETECTED_D3=$(python3 -c "from gatenx.intel import detect_d3_model; print(detect_d3_model() or '')" 2>/dev/null || true)
  if [ -n "$DETECTED_D3" ]; then
    ok "Detected installed d3 model: $DETECTED_D3"
  else
    info "No d3 model detected in Ollama — pulling d3:2b..."
    ollama pull d3:2b 2>&1 | tail -1 || warn "Could not pull d3:2b — run: ollama pull d3:2b"
    PULLED_D3=true
    DETECTED_D3=$(python3 -c "from gatenx.intel import detect_d3_model; print(detect_d3_model() or '')" 2>/dev/null || true)
  fi

  if [ -n "$DETECTED_D3" ]; then
    ACTUAL_D3_DIGEST=$(python3 - "$DETECTED_D3" <<'PY'
import json, sys, urllib.request
from gatenx.config import OLLAMA_URL
target = sys.argv[1]
try:
    with urllib.request.urlopen(f"{OLLAMA_URL.rstrip('/')}/api/tags", timeout=3) as resp:
        data = json.loads(resp.read())
    for m in data.get("models") or []:
        if m.get("name") == target:
            d = str(m.get("digest") or "").strip().lower()
            if d.startswith("sha256:"):
                d = d[7:]
            print(d)
            break
except Exception:
    pass
PY
)
    EXPECTED_D3_DIGEST="${D3_2B_PINNED_DIGEST#sha256:}"
    EXPECTED_D3_DIGEST="$(echo "$EXPECTED_D3_DIGEST" | tr '[:upper:]' '[:lower:]')"
    NEED_VERIFY=false
    if [ "$PULLED_D3" = true ] || [ "$DETECTED_D3" = "d3:2b" ] || [ -n "${GATENX_D3_DIGEST:-}" ]; then
      NEED_VERIFY=true
    fi
    if [ "$NEED_VERIFY" = true ] && [ "${GATENX_D3_ALLOW_UNPINNED:-0}" != "1" ]; then
      if [ -n "$ACTUAL_D3_DIGEST" ] && [ "$ACTUAL_D3_DIGEST" = "$EXPECTED_D3_DIGEST" ]; then
        ok "Verified $DETECTED_D3 digest (${ACTUAL_D3_DIGEST:0:16}...)"
      else
        warn "Digest mismatch for $DETECTED_D3 (expected ${EXPECTED_D3_DIGEST:0:16}..., got ${ACTUAL_D3_DIGEST:-unknown})"
        warn "  Refusing to persist unverified d3 model to settings.json (set GATENX_D3_DIGEST=<sha256> or GATENX_D3_ALLOW_UNPINNED=1 to override)."
        DETECTED_D3=""
      fi
    elif [ -n "$ACTUAL_D3_DIGEST" ]; then
      ok "d3 decision model ready: $DETECTED_D3 (digest ${ACTUAL_D3_DIGEST:0:16}...)"
    else
      ok "d3 decision model ready: $DETECTED_D3"
    fi
  elif [ "$PULLED_D3" = true ]; then
    warn "d3 model not available — neural + signatures + Artifact Shield still work"
  fi
fi

# ── 7. Initialize strict ~/.gatenx/settings.json & HTTPS CA cert ─────
echo ""
info "Configuring strict defaults (~/.gatenx/settings.json) & HTTPS Scanner CA..."
python3 - "$DETECTED_D3" <<'PY'
import sys
from gatenx.settings import SETTINGS_PATH, load_saved_settings, save_settings
from gatenx.scanner import CA_BUNDLE, CA_CERT, build_ca_bundle, generate_ca

detected_d3 = (sys.argv[1] or "").strip()
cfg = load_saved_settings()
created = not SETTINGS_PATH.exists()
changed = created
if detected_d3 and cfg.get("intel", {}).get("d3_model") != detected_d3:
    cfg.setdefault("intel", {})["d3_model"] = detected_d3
    changed = True
if changed:
    save_settings(cfg)
    print(f"  Saved default settings -> {SETTINGS_PATH} (mode={cfg['mode']}, d3_model={cfg['intel']['d3_model']})")
else:
    print(f"  Kept existing settings -> {SETTINGS_PATH} (mode={cfg['mode']}, d3_model={cfg['intel']['d3_model']})")

if not CA_CERT.exists():
    generate_ca()
else:
    build_ca_bundle()
    print(f"  HTTPS Scanner CA ready -> {CA_CERT} (combined bundle: {CA_BUNDLE})")
PY
ok "Default strict config & HTTPS CA ready"

# ── 8. Run tests ─────────────────────────────────────────────────────
if [ "$SKIP_TESTS" = false ]; then
  echo ""
  info "Running test suites..."
  SETUP_TEST_LOG_DIR="$(mktemp -d "${TMPDIR:-/tmp}/gatenx-setup-tests.XXXXXX")"
  trap 'rm -rf "$SETUP_TEST_LOG_DIR"' EXIT
  for suite in security_lint.py test_security.py test_policy_and_arch.py test_artifact_defense.py test_settings_and_openrouter.py test_multi_agent.py test_cli_wizard.py test_audit_regressions.py test_wave1_e2e.py test_wave2_e2e.py test_wave3_e2e.py test_v040_stage1_evidence.py test_v040_stage2_tarpit_drift.py test_v040_stage3_budget_mcp_drift.py test_v040_stage4_measure.py test_hardening_closure.py test_build_agent_traps.py mutation_check.py; do
    if GATENX_LOG_DIR="$SETUP_TEST_LOG_DIR" python3 "tests/$suite" >/dev/null 2>&1; then
      ok "$suite: PASSED"
    else
      warn "$suite had failures (run: python tests/$suite -v)"
    fi
  done
  if [ "$SKIP_MODEL" = false ]; then
    if GATENX_LOG_DIR="$SETUP_TEST_LOG_DIR" python3 tests/test_e2e.py >/dev/null 2>&1; then
      ok "test_e2e.py: PASSED"
    else
      warn "test_e2e.py had failures (check Ollama / model availability)"
    fi
  fi
fi

# ── Done ─────────────────────────────────────────────────────────────
echo ""
echo "=========================================="
echo "  Setup complete!"
echo "=========================================="
echo ""
case ":${PATH}:" in
  *":$HOME/.local/bin:"*) ;;
  *)
    warn "\$HOME/.local/bin is not in your PATH yet."
    echo '       Run once in this shell (or add to ~/.zshrc / ~/.bashrc):'
    echo '         export PATH="$HOME/.local/bin:$PATH"'
    echo ""
    ;;
esac
echo "  1) Run the interactive onboarding wizard (checks HTTPS, CA trust, Dashboard & envs):"
echo ""
echo "       gatenx --setup"
echo ""
echo "  2) Or start GateNx directly (Gateway + HTTPS Scanner + Threat Intel + Dashboard):"
echo ""
echo "       gatenx"
echo ""
echo "  3) Launch ANY AI agent protected with 1 command (zero shell pollution):"
echo ""
echo "       gatenx run --claude"
echo "       gatenx run --codex"
echo "       gatenx run --opencode"
echo "       gatenx run --kimi"
echo "       gatenx run --<any-cli-tool> [args...]"
echo ""
echo '  4) Or paste proxy + HTTPS CA env vars manually (or run `gatenx run --print-env`):'
echo ""
echo '       export HTTP_PROXY="http://127.0.0.1:8888" HTTPS_PROXY="http://127.0.0.1:8888"'
echo '       export http_proxy="http://127.0.0.1:8888" https_proxy="http://127.0.0.1:8888"'
echo '       export NO_PROXY="localhost,127.0.0.1,ollama.com,api.ollama.com,api.openai.com,api.anthropic.com,openrouter.ai"'
echo '       export no_proxy="$NO_PROXY"'
echo '       export SSL_CERT_FILE="$HOME/.content-scanner/ca-bundle.pem"'
echo '       export REQUESTS_CA_BUNDLE="$HOME/.content-scanner/ca-bundle.pem"'
echo '       export CURL_CA_BUNDLE="$HOME/.content-scanner/ca-bundle.pem"'
echo '       export NODE_EXTRA_CA_CERTS="$HOME/.content-scanner/ca.pem"'
echo '       export OPENAI_BASE_URL="http://127.0.0.1:9099/v1"'
echo '       export ANTHROPIC_BASE_URL="http://127.0.0.1:9099"'
echo ""
echo "  5) Security Console & CLI Help:"
echo "       http://127.0.0.1:9098   |   gatenx --help   |   gatenx run --help"
echo ""
