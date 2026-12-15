#!/usr/bin/env bash
# scripts/demo.sh - timeout-bounded demo path for Glass Order.
#
# Order is the design: read-only steps run first, so a wedged write op costs
# the tail and never the whole run. Every call is under `timeout`, and a
# failed write step degrades the run instead of aborting it.
#
# Usage:  ./scripts/demo.sh                 # TCP emulator at 127.0.0.1:7600
#         HID="glassctl --hid" ./scripts/demo.sh
#         STEP_TIMEOUT=25 ./scripts/demo.sh
set -uo pipefail   # deliberately not -e: we continue past failures

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
CLI="${GLASSCTL_BIN:-$ROOT/target/release/glassctl}"
[ -x "$CLI" ] || CLI="$(command -v glassctl || true)"
HID="${HID:-$CLI}"
STEP_TIMEOUT="${STEP_TIMEOUT:-25}"
LOG="${LOG:-/tmp/go-demo}"
mkdir -p "$LOG"

pass=0; fail=0; total=0
LAST_TX=""

step() {  # step <label> <cmd...>
  local label="$1"; shift
  total=$((total+1))
  local out="$LOG/$(printf '%02d' "$total")-${label// /_}.log"
  timeout "$STEP_TIMEOUT" $HID "$@" >"$out" 2>&1
  local rc=$?
  if [ $rc -eq 0 ]; then
    printf '  PASS  %-22s %s\n' "$label" "$(head -c 90 "$out" | tr '\n' ' ')"
    pass=$((pass+1))
  else
    if [ $rc -eq 124 ]; then
      printf '  HANG  %-22s no reply in %ss\n' "$label" "$STEP_TIMEOUT"
    else
      printf '  FAIL  %-22s rc=%s %s\n' "$label" "$rc" "$(head -c 90 "$out" | tr '\n' ' ')"
    fi
    fail=$((fail+1))
  fi
  return $rc
}

# Remember the tx id of the last accepted intent for the receipt step.
capture_tx() {
  local out
  out="$(ls -t "$LOG"/0*-submit*.log 2>/dev/null | head -1)"
  [ -n "$out" ] && LAST_TX="$(sed -n 's/.*tx_id=\([0-9a-f]\{64\}\).*/\1/p' "$out" | tail -1)"
}

echo "== Phase A: read-only (the guaranteed floor) =="
step "ping"   ping
step "status" status
step "diag"   diag
step "enroll" enroll
EPOCH="$(sed -n 's/.*epoch=\([0-9][0-9]*\).*/\1/p' "$LOG"/02-status.log 2>/dev/null | head -1)"
step "export" export --epoch "${EPOCH:-1}" --out "$LOG/export"
a_pass=$pass; a_total=$total

echo
echo "== Phase B: write path (may wedge) =="
step "epoch open" epoch open
for i in 1 2 3; do
  step "submit $i" intent send --user demo --message "demo-cell-$i" --nonce "$i" && capture_tx
done
step "epoch close" epoch close
if [ -n "$LAST_TX" ]; then
  step "get receipt" intent get --tx-id "$LAST_TX"
else
  total=$((total+1)); fail=$((fail+1))
  printf '  FAIL  %-22s no tx id captured from the submit output\n' "get receipt"
fi
step "ping after" ping
b_pass=$((pass-a_pass)); b_total=$((total-a_total))

echo
echo "================================"
printf 'SUMMARY: %d/%d passed (%d failed)\n' "$pass" "$total" "$fail"
printf '  Phase A read-only : %d/%d\n' "$a_pass" "$a_total"
printf '  Phase B write path: %d/%d\n' "$b_pass" "$b_total"
if [ "$b_pass" -eq "$b_total" ]; then
  echo "  STATUS: FULL PASS"
elif [ "$a_pass" -eq "$a_total" ]; then
  echo "  STATUS: DEGRADED - read path clean, write path wedges (known, diagnosed)"
else
  echo "  STATUS: FAIL - read path broken"
fi
echo "================================"
exit 0
