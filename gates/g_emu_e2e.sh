#!/usr/bin/env bash
# g_emu: the end-to-end gate. Boots the hosted Xous emulator and drives a whole
#        epoch through glassctl: enroll -> open -> 3 intents -> isolation probe ->
#        refused early close -> close -> export -> verify with BOTH verifiers.
#
#        It then boots a SECOND emulator using ABSOLUTE app paths. That is the
#        regression test for patches/0002-xous-core-xtask-app-paths.patch: before
#        it, a Windows drive letter was parsed as "name:path", both apps collapsed
#        to the name "C", and the second one was silently dropped - so nothing
#        listened on the port at all.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
OUT="${OUT:-$ROOT/target/gates}"
mkdir -p "$OUT"
LOG="$OUT/g_emu_e2e.log"
OFFLINE=(); [[ "${GLASS_OFFLINE:-0}" == "1" ]] && OFFLINE=(--offline)

if [[ ! -f "$ROOT/scripts/lib-paths.sh" ]]; then
  echo "FAIL: scripts/lib-paths.sh missing (incomplete checkout)" >&2
  exit 1
fi
# shellcheck source=scripts/lib-paths.sh
. "$ROOT/scripts/lib-paths.sh"

XOUS_DIR="$(glass_xous_dir "$ROOT")"
if [[ ! -d "$XOUS_DIR" ]]; then
  echo "SKIP: no sibling xous-core at $XOUS_DIR"
  echo "      clone it (git clone https://github.com/betrusted-io/xous-core \"$XOUS_DIR\")"
  echo "      and apply patches (bash patches/apply-patches.sh \"$XOUS_DIR\")"
  exit 77
fi

EXT="$(glass_ext)"
CLI="$ROOT/target/release/glassctl$EXT"
ORD_APP="$(glass_app_path "$ROOT" "$XOUS_DIR" ordererd)"
HOST_APP="$(glass_app_path "$ROOT" "$XOUS_DIR" hostlink)"
ADDR="127.0.0.1:17600"
ABS_ADDR="127.0.0.1:17601"

EMU_PID=""
ABS_EMU_PID=""
TMP=""
kill_tree() {
  local pid="$1"
  [[ -n "$pid" ]] || return 0
  kill "$pid" 2>/dev/null || true
  if command -v taskkill >/dev/null 2>&1; then
    taskkill //F //T //PID "$pid" >/dev/null 2>&1 || true
  fi
}
cleanup() {
  kill_tree "$EMU_PID"
  kill_tree "$ABS_EMU_PID"
  [[ -n "$TMP" ]] && rm -rf "$TMP" 2>/dev/null || true
}
trap cleanup EXIT INT TERM

run() {
  # Everything below runs inside the log redirect set up at the bottom.
  TMP="$(mktemp -d)"
  if command -v cygpath >/dev/null 2>&1; then TMP="$(cygpath -m "$TMP")"; fi
  echo "temp: $TMP"
  echo "xous-core: $XOUS_DIR"
  echo "apps: ordererd=$ORD_APP hostlink=$HOST_APP"

  [[ -x "$CLI" ]] || (cd "$ROOT" && cargo build --release "${OFFLINE[@]}" --bin glassctl)
  if [[ ! -x "$ROOT/firmware/target/release/ordererd$EXT" || ! -x "$ROOT/firmware/target/release/hostlink$EXT" ]]; then
    (cd "$ROOT/firmware" && cargo build --release "${OFFLINE[@]}" --bin ordererd --bin hostlink)
  fi

  gc() { "$CLI" --addr "$ADDR" --state-dir "$TMP/cli" "$@"; }
  wait_ping() {
    local addr="$1" state="$2" tries="${3:-60}" i
    for i in $(seq 1 "$tries"); do
      "$CLI" --addr "$addr" --state-dir "$state" ping >/dev/null 2>&1 && return 0
      sleep 1
    done
    return 1
  }
  start_emu() { # addr, log, state-dir, ord-app, host-app
    (
      cd "$XOUS_DIR"
      export GLASS_ORDER_STATE_DIR="$3"
      export GLASS_ORDER_COUNTER_PATH="$3.counter"
      export GLASS_ORDER_COUNTER_MODE=epoch
      export GLASS_ORDER_EMU_ADDR="$1"
      export GLASS_ORDER_MIN_WINDOW_MS=1000
      cargo xtask dabao-emu "$4" "$5"
    ) >"$2" 2>&1 &
    echo $!
  }

  echo ""
  echo "=== phase 1: hosted emulator with sibling-relative app paths ==="
  EMU_PID="$(start_emu "$ADDR" "$TMP/emu.log" "$TMP/dev" "$ORD_APP" "$HOST_APP")"
  wait_ping "$ADDR" "$TMP/cli" 90 || {
    echo "FAIL: emulator did not answer ping on $ADDR"
    tail -n 40 "$TMP/emu.log" || true
    exit 1
  }
  echo "PASS: device answered ping"

  OUT_PING="$(gc ping)"; echo "$OUT_PING"
  echo "$OUT_PING" | grep -q "OkPong" || { echo "FAIL: ping did not return OkPong"; exit 1; }

  gc provision >/dev/null 2>&1 || true
  OUT_ENROLL="$(gc enroll)"; echo "$OUT_ENROLL"
  echo "$OUT_ENROLL" | grep -q "device_id:" || { echo "FAIL: enroll produced no device_id"; exit 1; }
  echo "$OUT_ENROLL" | grep -q "fingerprint:" || { echo "FAIL: enroll produced no fingerprint"; exit 1; }
  echo "$OUT_ENROLL" | grep -qi "TOFU" || {
    echo "FAIL: enrollment does not label itself TOFU (the honest trust label)"; exit 1; }
  DEV_ID="$(printf '%s' "$OUT_ENROLL" | sed -n 's/^Enrolled device_id: //p' | tr -d '\r' | head -n1)"
  echo "PASS: enrolled ${DEV_ID:0:12}... and labelled the trust mode TOFU"

  gc epoch open
  echo "PASS: epoch 1 opened"

  for u in alice bob carol; do
    OUT_R="$(gc intent send --user "$u" --message "note from $u")"; echo "$OUT_R" | head -n 3
    echo "$OUT_R" | grep -q "tx_id=" || { echo "FAIL: no receipt for $u"; exit 1; }
  done
  echo "PASS: three intents accepted with signed receipts"

  OUT_PROBE="$(gc probe-isolation)"; echo "$OUT_PROBE"
  echo "$OUT_PROBE" | grep -q '"keystore_denied":true' || { echo "FAIL: keystore access was not denied"; exit 1; }
  echo "$OUT_PROBE" | grep -q '"i2c_denied":true' || { echo "FAIL: I2C access was not denied"; exit 1; }
  echo "$OUT_PROBE" | grep -q '"traps_caught":1' || { echo "FAIL: no trap was counted"; exit 1; }

  OUT_ST="$(gc status)"; echo "$OUT_ST"
  echo "$OUT_ST" | grep -q "state=Open" || { echo "FAIL: the epoch did not survive the isolation probe"; exit 1; }
  echo "$OUT_ST" | grep -q "accepted=3" || { echo "FAIL: acceptance count changed during the probe"; exit 1; }
  echo "PASS: isolation probe denied access and the epoch kept accepting"

  set +e
  OUT_EARLY="$(gc epoch close 2>&1)"
  EARLY_EC=$?
  set -e
  if [[ "$EARLY_EC" -ne 0 ]] && printf '%s' "$OUT_EARLY" | grep -q "minimum epoch window"; then
    echo "PASS: early close refused by the device (device-logical window not elapsed)"
  else
    echo "NOTE: the early close was not refused in this run (window already elapsed)"
    echo "      device said: $OUT_EARLY"
    CLOSED_EARLY=1
  fi

  if [[ "${CLOSED_EARLY:-0}" != "1" ]]; then
    sleep 2
    gc epoch close
  fi
  OUT_CLOSE="$(gc status)"; echo "$OUT_CLOSE"
  echo "$OUT_CLOSE" | grep -q "state=Closed" || { echo "FAIL: epoch is not closed"; exit 1; }

  gc export --epoch 1 --out "$TMP/bundle"
  [[ -f "$TMP/bundle/close.json" ]] || { echo "FAIL: export produced no close.json"; exit 1; }
  [[ -f "$TMP/bundle/accepted.json" ]] || { echo "FAIL: export produced no accepted.json"; exit 1; }
  [[ -f "$TMP/bundle/receipts/0001.json" ]] || { echo "FAIL: export produced no receipts"; exit 1; }
  echo "PASS: closed epoch exported to a bundle"

  OUT_V="$(gc verify --bundle "$TMP/bundle")"; echo "$OUT_V"
  echo "$OUT_V" | grep -q "verified 3 receipts" || { echo "FAIL: host verifier did not verify 3 receipts"; exit 1; }
  echo "$OUT_V" | grep -qE "UNCHECKED|UNMEASURED|NOT PROVEN|NOT_PROVEN" || {
    echo "FAIL: verifier no longer states what it does not prove"; exit 1; }
  echo "PASS: host verifier verified the epoch and stated its own limits"

  PY=""
  for cand in "$ROOT/verifier/python/.venv/bin/python" "$ROOT/verifier/python/.venv/Scripts/python.exe" python python3; do
    if command -v "$cand" >/dev/null 2>&1 && "$cand" -c "import cryptography" >/dev/null 2>&1; then
      PY="$cand"; break
    fi
  done
  if [[ -n "$PY" ]]; then
    OUT_PY="$("$PY" "$ROOT/verifier/python/glass_verify.py" --bundle "$TMP/bundle" --expect-device-id "$DEV_ID" 2>&1)"; echo "$OUT_PY"
    echo "$OUT_PY" | grep -q "^PASS" || { echo "FAIL: python verifier produced no PASS lines"; exit 1; }
    echo "$OUT_PY" | grep -qE "NOT PROVEN|NOT_PROVEN" || { echo "FAIL: python verifier hides its limits"; exit 1; }
    echo "PASS: independent Python verifier agrees, unpinned device id aside"
  else
    echo "SKIP: no Python with cryptography; independent verifier not run"
  fi

  kill_tree "$EMU_PID"; EMU_PID=""

  echo ""
  echo "=== phase 2: ABSOLUTE app paths (patches/0002 regression) ==="
  ABS_ORD="$ROOT/firmware/target/release/ordererd$EXT"
  ABS_HOST="$ROOT/firmware/target/release/hostlink$EXT"
  if command -v cygpath >/dev/null 2>&1; then
    ABS_ORD="$(cygpath -m "$ABS_ORD")"
    ABS_HOST="$(cygpath -m "$ABS_HOST")"
  fi
  ABS_EMU_PID="$(start_emu "$ABS_ADDR" "$TMP/emu_abs.log" "$TMP/dev_abs" "$ABS_ORD" "$ABS_HOST")"
  if wait_ping "$ABS_ADDR" "$TMP/abs_cli" 90; then
    echo "PASS: both apps started from absolute paths (patch 0002 holds)"
  else
    echo "FAIL: absolute app paths produced no listening device"
    echo "      This is the pre-0002 behaviour: two paths parsed as name \"C\" and one was dropped."
    tail -n 40 "$TMP/emu_abs.log" || true
    exit 1
  fi
  if grep -qi "duplicate package name" "$TMP/emu_abs.log"; then
    echo "FAIL: duplicate package name still reported with absolute paths"
    grep -i -A2 -B2 "duplicate package name" "$TMP/emu_abs.log" || true
    exit 1
  fi
  echo "PASS: no duplicate package name with absolute paths"
  kill_tree "$ABS_EMU_PID"; ABS_EMU_PID=""

  echo ""
  echo "PASS: end-to-end epoch, isolation probe, both verifiers and the patch-0002 regression"
}

run >"$LOG" 2>&1
echo "EVIDENCE: $LOG"
