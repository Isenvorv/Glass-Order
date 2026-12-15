#!/usr/bin/env bash
# g_B: firmware workspace tests on the host, plus the riscv32imac-unknown-xous-elf
#      cross-build of the two shipped apps.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
OUT="${OUT:-$ROOT/target/gates}"
mkdir -p "$OUT"
LOG="$OUT/g_B_firmware.log"
OFFLINE=(); [[ "${GLASS_OFFLINE:-0}" == "1" ]] && OFFLINE=(--offline)
TARGET="riscv32imac-unknown-xous-elf"

{
  echo "=== g_B FIRMWARE GATE ==="
  cd "$ROOT/firmware"
  echo "--- cargo test --release --workspace (host-hosted unit/integration tests)"
  cargo test --release "${OFFLINE[@]}" --workspace

  if rustup target list --installed 2>/dev/null | grep -qx "$TARGET"; then
    echo "--- cargo build --release --target $TARGET --bin ordererd --bin hostlink"
    cargo build --release "${OFFLINE[@]}" --target "$TARGET" --bin ordererd --bin hostlink
  else
    echo "SKIP: rustup target $TARGET is not installed"
    echo "      install it with: rustup target add $TARGET"
  fi
  echo "PASS: firmware tests ran (see SKIP lines above, if any, for the cross-build)"
} >"$LOG" 2>&1
echo "EVIDENCE: $LOG"
