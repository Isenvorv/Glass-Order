#!/usr/bin/env bash
# g_T4: the BIO co-notary (WITNESS-TALLY). Runs the differential oracle tests and
#       checks that the device-side program, the host-side decode and the protocol
#       document cannot drift apart.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
OUT="${OUT:-$ROOT/target/gates}"
mkdir -p "$OUT"
LOG="$OUT/g_T4_witness.log"
OFFLINE=(); [[ "${GLASS_OFFLINE:-0}" == "1" ]] && OFFLINE=(--offline)

{
  echo "=== g_T4 BIO WITNESS GATE ==="

  cd "$ROOT"
  echo "--- cargo test -p glass-model --release witness"
  cargo test --release "${OFFLINE[@]}" -p glass-model witness

  echo "--- static: device program, host decode and log line agree"
  grep -q 'mv x10, x17' "$ROOT/firmware/ordererd/src/main.rs" || {
    echo "FAIL: witness BIO program no longer reads x17"; exit 1; }
  grep -q 'mv x11, x31' "$ROOT/firmware/ordererd/src/main.rs" || {
    echo "FAIL: witness BIO program no longer reads the x31 cycle counter"; exit 1; }
  grep -q 'recover_cycle_stamp' "$ROOT/crates/glass-model/src/witness.rs" || {
    echo "FAIL: recover_cycle_stamp missing from glass-model"; exit 1; }
  grep -q 'recover_cycle_stamp' "$ROOT/firmware/ordererd/src/main.rs" || {
    echo "FAIL: ordererd does not use recover_cycle_stamp"; exit 1; }
  grep -q 'BIO_WITNESS epoch={} seq={} tag=0x{:08x} cycles=0x{:08x}' "$ROOT/firmware/ordererd/src/main.rs" || {
    echo "FAIL: BIO_WITNESS log line does not report the recovered cycle stamp"; exit 1; }
  grep -q 'BIO_WITNESS_TIMEOUT' "$ROOT/firmware/ordererd/src/main.rs" || {
    echo "FAIL: a missing witness core is not reported"; exit 1; }
  grep -q 'recover_cycle_stamp' "$ROOT/docs/BIO_WITNESS.md" || {
    echo "FAIL: docs/BIO_WITNESS.md does not document the cycle-stamp recovery"; exit 1; }
  echo "PASS (static): program, decode, log line and docs agree"

  echo "PASS: BIO witness oracle and cycle-stamp algebra verified"
} >"$LOG" 2>&1
echo "EVIDENCE: $LOG"
