#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

PY=""
for cand in "./verifier/python/.venv/bin/python" "./verifier/python/.venv/Scripts/python.exe" python python3; do
  if command -v "$cand" >/dev/null 2>&1 && "$cand" -c "import cryptography, pytest" >/dev/null 2>&1; then
    PY="$cand"
    break
  fi
done
if [[ -z "$PY" ]]; then
  echo "FAIL: no working Python with cryptography & pytest found" >&2
  exit 1
fi

echo "=== 0. Verify xous-core B1 Dabao patch applies cleanly ==="
bash patches/apply-patches.sh

echo "=== 1. Host workspace tests, 100k + full-stack M2 Roulette, 1M proptest (B14), & release binaries ==="
cargo test --workspace --release
cargo test --release -p glass-test-vectors m2_front_run_roulette_uniform_vs_leaky_beacon_control -- --ignored --nocapture
cargo test --release -p glass-proto --test proptest_mutations -- --ignored --nocapture
cargo build --workspace --release

echo "=== 2. Firmware unit tests (incl. BIO-sim VCD & RRAM slot budget) & Xous RISC-V build ==="
(cd firmware && cargo test --release --workspace && cargo build --target riscv32imac-unknown-xous-elf --release)

echo "=== 3. Solidity GlassLog Forge tests (--gas-report) ==="
(cd contracts && forge test --gas-report)

echo "=== 4. Independent Python, JS/WebCrypto/Pure-JS, & Honesty Machine UI tests ==="
"$PY" -m pytest -v verifier/python
node --test verifier/js/test_verify.mjs web/test_web.mjs

echo "=== 5. Verify prev_close_missing fixture exits non-zero with PREV_CLOSE_MISSING (unattributable) ==="
set +e
WC_OUT="$(./target/release/glassctl verify --bundle evidence/prev_close_missing 2>&1)"
WC_EC=$?
set -e
echo "$WC_OUT"
if [[ "$WC_EC" -eq 0 ]]; then
  echo "FAIL: prev_close_missing unexpectedly exited 0" >&2
  exit 1
fi
if ! echo "$WC_OUT" | grep -q "PREV_CLOSE_MISSING"; then
  echo "FAIL: prev_close_missing output did not name PREV_CLOSE_MISSING" >&2
  exit 1
fi

echo "=== 6. Run operational Problem-Edge harnesses (silence, arrival, first-contact, time, silicon) ==="
./target/release/glassctl problem all --drop-before-device

echo "=== 7. Run claims-lint ==="
bash scripts/claims-lint.sh

echo "=== 8. Reproducible checks complete ==="
