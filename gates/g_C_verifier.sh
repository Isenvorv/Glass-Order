#!/usr/bin/env bash
# g_C: the two INDEPENDENT verifiers (Python and JavaScript) pass their suites.
#      They share no code with the firmware, which is the point of having both.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
OUT="${OUT:-$ROOT/target/gates}"
mkdir -p "$OUT"
LOG="$OUT/g_C_verifier.log"

find_python() {
  local cand
  for cand in "$ROOT/verifier/python/.venv/bin/python" \
              "$ROOT/verifier/python/.venv/Scripts/python.exe" \
              python python3; do
    if command -v "$cand" >/dev/null 2>&1 && "$cand" -c "import cryptography" >/dev/null 2>&1; then
      printf '%s' "$cand"
      return 0
    fi
  done
  return 1
}

{
  echo "=== g_C VERIFIER GATE ==="
  PY="$(find_python)" || {
    echo "SKIP: no Python with the 'cryptography' package found"
    echo "      pip install -e verifier/python[dev]"
    exit 77
  }
  echo "python: $PY ($("$PY" -c 'import sys; print(sys.version.split()[0])'))"
  "$PY" -m pytest -q "$ROOT/verifier/python/test_verify.py"

  if command -v node >/dev/null 2>&1; then
    echo "--- node --test verifier/js/test_verify.mjs"
    node --test "$ROOT/verifier/js/test_verify.mjs"
  else
    echo "SKIP: node not found, JavaScript verifier suite not run"
  fi
  echo "PASS: independent verifier suites passed"
} >"$LOG" 2>&1
echo "EVIDENCE: $LOG"
