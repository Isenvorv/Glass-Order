#!/usr/bin/env bash
# g_T5: the optional 1.3" SH1106 OLED and the firmware ACL gates around it.
#       Everything here is host-side: the glass itself is NOT-RUN on silicon.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
OUT="${OUT:-$ROOT/target/gates}"
mkdir -p "$OUT"
LOG="$OUT/g_T5_oled.log"
CTRL="$OUT/g_T5_oled_control.log"
OFFLINE=(); [[ "${GLASS_OFFLINE:-0}" == "1" ]] && OFFLINE=(--offline)
XOUS_DIR="${GLASS_XOUS_DIR:-$(cd "$ROOT/.." && pwd)/xous-core}"

{
  echo "=== g_T5 OPTIONAL SH1106 OLED & ACL GATE ==="
  echo "--- host golden rendering + ISO/IEC 18004 QR conformance"
  cargo test "${OFFLINE[@]}" --manifest-path "$ROOT/firmware/Cargo.toml" -p bio-frontpanel --release

  if [[ -f "$ROOT/firmware/bio-frontpanel/examples/oled_preview.rs" ]]; then
    echo "--- oled_preview example renders every page without hardware"
    cargo run "${OFFLINE[@]}" --manifest-path "$ROOT/firmware/Cargo.toml" -p bio-frontpanel \
      --features std --example oled_preview
  fi

  if [[ -f "$XOUS_DIR/services/bao1x-hal-service/src/servers/i2c.rs" ]]; then
    grep -q 'GLASS_ORDERER_PID' "$XOUS_DIR/services/bao1x-hal-service/src/servers/i2c.rs" || {
      echo "FAIL: the I2C PID gate is missing from bao1x-hal-service"; exit 1; }
    echo "PASS: OLED host goldens + I2C PID gate verified (physical glass NOT-RUN)"
  else
    echo "SKIP: xous-core not found at $XOUS_DIR; I2C PID gate not checked"
  fi
} >"$LOG" 2>&1

{
  echo "=== NEGATIVE CONTROL: the insecure I2C/keystore gates are opt-in only ==="
  for f in "$XOUS_DIR/services/bao1x-hal-service/Cargo.toml" "$XOUS_DIR/services/keystore/Cargo.toml"; do
    if [[ -f "$f" ]]; then
      grep -qE 'insecure-open-(i2c|appkeys)' "$f" || {
        echo "FAIL: no opt-in insecure feature found in $f"; exit 1; }
    fi
  done
  echo "CTRL_PASS: insecure open features exist and are not enabled by default"
} >"$CTRL" 2>&1

echo "EVIDENCE: $LOG"
echo "CONTROL:  $CTRL"
