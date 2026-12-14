#!/usr/bin/env bash
set -euo pipefail

PY="${PYTHON:-}"
if [ -z "$PY" ]; then
  for cand in ./verifier/python/.venv/bin/python ./verifier/python/.venv/Scripts/python.exe python python3; do
    if command -v "$cand" >/dev/null 2>&1 && "$cand" -c "import cryptography" >/dev/null 2>&1; then
      PY="$cand"
      break
    fi
  done
fi
if [ -z "$PY" ]; then
  echo "FAIL: no working Python with cryptography found" >&2
  exit 1
fi

for kind in valid recovery; do
  echo "=== Verifying evidence/$kind (expect PASS) ==="
  "$PY" verifier/python/glass_verify.py "evidence/$kind" "evidence/$kind/executed_block.json"
done

for kind in omission injection reordering rollback prev_close_missing; do
  echo "=== Verifying evidence/$kind (expect FAIL detection) ==="
  if "$PY" verifier/python/glass_verify.py "evidence/$kind" "evidence/$kind/executed_block.json"; then
    echo "ERROR: expected $kind fixture to fail verification!" >&2
    exit 1
  fi
done

echo "=== Verifying all fixtures with Node JS/WebCrypto verifier ==="
node --test verifier/js/test_verify.mjs

echo "All evidence fixtures (valid, recovery, omission, injection, reordering, rollback, prev_close_missing) verified across Python and JS."
