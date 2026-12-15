#!/usr/bin/env bash
# g_A: host workspace builds and passes its test suite.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
OUT="${OUT:-$ROOT/target/gates}"
mkdir -p "$OUT"
LOG="$OUT/g_A_host.log"
OFFLINE=(); [[ "${GLASS_OFFLINE:-0}" == "1" ]] && OFFLINE=(--offline)

{
  echo "=== g_A HOST GATE ==="
  cd "$ROOT"
  echo "--- cargo build --release --bin glassctl"
  cargo build --release "${OFFLINE[@]}" --bin glassctl
  echo "--- cargo test --release --workspace"
  cargo test --release "${OFFLINE[@]}" --workspace
  echo "PASS: host workspace built and tested"
} >"$LOG" 2>&1
echo "EVIDENCE: $LOG"
