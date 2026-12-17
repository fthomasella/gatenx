#!/usr/bin/env bash
# GateNx — One-command setup.
#
# What this does:
#   1. Creates a Python virtual environment and installs the `gatenx` CLI (zero core deps)
#   2. Installs optional neural classifier dependencies (PyTorch or lightweight ONNX)
#   3. Downloads the HuggingFace model (~600MB PyTorch / ~300MB ONNX, one time)
#   4. Auto-detects (or pulls) the Ollama d3 decision model & writes balanced settings.json
#   5. Generates the RFC 5280 HTTPS Scanner CA certificate (~/.content-scanner/ca.pem)
#   6. Runs all GateNx security, artifact, multi-agent & architecture test suites
#
# Usage:
#   ./setup.sh                    # full setup (PyTorch backend)
#   ./setup.sh --onnx             # lightweight setup (quantized ONNX Runtime, zero PyTorch)
#   ./setup.sh --skip-model       # core stdlib-only setup (regex + directive mode)
#   ./setup.sh --skip-tests       # skip the test suite

set -euo pipefail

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
pip install -q --no-deps -e . 2>/dev/null || warn "Editable install skipped (you can still run: python -m gatenx)"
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
    pip install -q -r requirements-onnx.txt
    ok "Installed: onnxruntime + transformers + huggingface_hub (zero PyTorch)"
    MODEL_SIZE_HINT="~300MB quantized ONNX"
    SETUP_BACKEND="onnx"
  else
    info "Installing optional PyTorch backend (~2GB — use ./setup.sh --onnx for lightweight zero-PyTorch)..."
    pip install -q -r requirements.txt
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
    DETECTED_D3=$(python3 -c "from gatenx.intel import detect_d3_model; print(detect_d3_model() or '')" 2>/dev/null || true)
    if [ -n "$DETECTED_D3" ]; then
      ok "d3 decision model ready: $DETECTED_D3"
    else
      warn "d3 model not available — neural + signatures + Artifact Shield still work"
    fi
  fi
fi

# ── 7. Initialize balanced ~/.gatenx/settings.json & HTTPS CA cert ───
echo ""
info "Configuring balanced defaults (~/.gatenx/settings.json) & HTTPS Scanner CA..."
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
    print(f"  Saved balanced settings -> {SETTINGS_PATH} (mode={cfg['mode']}, d3_model={cfg['intel']['d3_model']})")
else:
    print(f"  Kept existing settings -> {SETTINGS_PATH} (mode={cfg['mode']}, d3_model={cfg['intel']['d3_model']})")

if not CA_CERT.exists():
    generate_ca()
else:
    build_ca_bundle()
    print(f"  HTTPS Scanner CA ready -> {CA_CERT} (combined bundle: {CA_BUNDLE})")
PY
ok "Default balanced config & HTTPS CA ready"

# ── 8. Run tests ─────────────────────────────────────────────────────
if [ "$SKIP_TESTS" = false ]; then
  echo ""
  info "Running test suites..."
  for suite in test_security.py test_policy_and_arch.py test_artifact_defense.py test_settings_and_openrouter.py test_multi_agent.py test_cli_wizard.py test_audit_regressions.py; do
    if python3 "tests/$suite" >/dev/null 2>&1; then
      ok "$suite: PASSED"
    else
      warn "$suite had failures (run: python tests/$suite -v)"
    fi
  done
  if [ "$SKIP_MODEL" = false ]; then
    if python3 tests/test_e2e.py >/dev/null 2>&1; then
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
