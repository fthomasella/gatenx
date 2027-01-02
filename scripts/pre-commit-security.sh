#!/usr/bin/env bash
# GateNx Pre-Commit Security Gate
# Install via: make install-hooks
# Enforces:
#   1. Zero private security/ files staged
#   2. Zero-deps AST check, unsafe API ban, empirical ReDoS fuzzer & dogfooding
#   3. 100% security-gate mutation check when gatenx/ is modified

set -euo pipefail

REPO_ROOT="$(git rev-parse --show-toplevel)"
cd "$REPO_ROOT"

# 1. Hard-block staging any private security/ or images/security/ files
STAGED_PRIVATE="$(git diff --cached --name-only -- security/ images/security/ || true)"
if [ -n "$STAGED_PRIVATE" ]; then
  echo "BLOCKED: Refusing to commit private files under security/ or images/security/:" >&2
  echo "$STAGED_PRIVATE" >&2
  exit 1
fi

# Pick repo venv python if available, else system python3
if [ -x "$REPO_ROOT/.venv/bin/python" ]; then
  PY="$REPO_ROOT/.venv/bin/python"
else
  PY="python3"
fi

TMP_LOG_DIR="$(mktemp -d "${TMPDIR:-/tmp}/gatenx-precommit.XXXXXX")"
trap 'rm -rf "$TMP_LOG_DIR"' EXIT

echo "[gatenx pre-commit] Running static security linter & ReDoS fuzzer..."
GATENX_LOG_DIR="$TMP_LOG_DIR" "$PY" tests/security_lint.py

# Run syntax + mutation gate whenever gatenx/ or tests/ files are staged
STAGED_PY="$(git diff --cached --name-only -- 'gatenx/*.py' 'tests/*.py' || true)"
if [ -n "$STAGED_PY" ]; then
  echo "[gatenx pre-commit] Running syntax check..."
  "$PY" -m py_compile gatenx/*.py tests/*.py

  echo "[gatenx pre-commit] Running security-gate mutation check..."
  GATENX_LOG_DIR="$TMP_LOG_DIR" "$PY" tests/mutation_check.py
fi

echo "[gatenx pre-commit] All security gates passed."
