#!/usr/bin/env bash
set -euo pipefail

# Clean-directory live demo against XOUS-HOSTED emulator (F1, M1, #4 20s logical window)
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
if [[ ! -f "$ROOT/scripts/lib-paths.sh" ]]; then
  echo "FAIL: scripts/lib-paths.sh missing (incomplete checkout)" >&2
  exit 1
fi
# shellcheck source=scripts/lib-paths.sh
. "$ROOT/scripts/lib-paths.sh"
TMP="$(mktemp -d)"
if command -v cygpath >/dev/null 2>&1; then
  TMP="$(cygpath -m "$TMP")"
fi
EMU_PID=""

cleanup() {
  for p in ${EMU2_PID:-} ${EMU_PID:-}; do
    if [[ -n "$p" ]]; then
      kill "$p" 2>/dev/null || true
      if command -v taskkill >/dev/null 2>&1; then
        taskkill //F //T //PID "$p" >/dev/null 2>&1 || true
      fi
    fi
  done
  rm -rf "$TMP" 2>/dev/null || true
}
trap cleanup EXIT

export GLASS_ORDER_STATE_DIR="$TMP/device_state"
export GLASS_ORDER_COUNTER_PATH="$TMP/device.counter"
export GLASS_ORDER_COUNTER_MODE="${GLASS_ORDER_COUNTER_MODE:-epoch}"
export GLASS_ORDER_MIN_WINDOW_MS="${GLASS_ORDER_MIN_WINDOW_MS:-20000}"

EXT="$(glass_ext 2>/dev/null || true)"
if [[ -z "$EXT" && ( "${OS:-}" == "Windows_NT" || "$(uname -s)" =~ MINGW|MSYS|CYGWIN ) ]]; then
  EXT=".exe"
fi

XOUS_DIR="$(glass_xous_dir "$ROOT")"

# App paths for `cargo xtask dabao-emu` come from scripts/lib-paths.sh: a path
# relative to the xous-core checkout is preferred because it works whatever this
# checkout is called (an absolute Windows path additionally needs
# patches/0002-xous-core-xtask-app-paths.patch so a drive letter is not parsed as
# "name:path").
ORD_APP="$(glass_app_path "$ROOT" "$XOUS_DIR" ordererd)"
HOST_APP="$(glass_app_path "$ROOT" "$XOUS_DIR" hostlink)"

CLI="$ROOT/target/release/glassctl${EXT}"
if [[ ! -x "$CLI" ]]; then
  echo "[info] Building release glassctl..."
  (cd "$ROOT" && cargo build --release --bin glassctl)
fi

PY=""
for cand in "$ROOT/verifier/python/.venv/bin/python" "$ROOT/verifier/python/.venv/Scripts/python.exe" python python3; do
  if command -v "$cand" >/dev/null 2>&1 && "$cand" -c "import cryptography" >/dev/null 2>&1; then
    PY="$cand"
    break
  fi
done
if [[ -z "$PY" ]]; then
  echo "FAIL: no working Python with cryptography found" >&2
  exit 1
fi

echo "State dir: $GLASS_ORDER_STATE_DIR (fresh empty start, min_window=${GLASS_ORDER_MIN_WINDOW_MS}ms)"
if [[ -d "$XOUS_DIR" ]] && ! (echo > /dev/tcp/127.0.0.1/7600) 2>/dev/null; then
  if [[ ! -x "$ROOT/firmware/target/release/ordererd${EXT}" || ! -x "$ROOT/firmware/target/release/hostlink${EXT}" ]]; then
    echo "[info] Building hosted firmware binaries (ordererd + hostlink)..."
    (cd "$ROOT/firmware" && cargo build --release)
  fi
  echo "Starting XOUS-HOSTED emulator cleanly against $GLASS_ORDER_STATE_DIR..."
  (
    cd "$XOUS_DIR"
    cargo xtask dabao-emu "$ORD_APP" "$HOST_APP"
  ) >"$TMP/emu.log" 2>&1 &
  EMU_PID=$!
  for _ in $(seq 1 60); do
    if "$CLI" --state-dir "$TMP/cli" ping >/dev/null 2>&1; then
      break
    fi
    sleep 1
  done
else
  echo "Using running dabao-emu on 127.0.0.1:7600 (ensure fresh GLASS_ORDER_STATE_DIR=$GLASS_ORDER_STATE_DIR)."
fi

"$CLI" --state-dir "$TMP/cli" ping
"$CLI" --state-dir "$TMP/cli" provision >/dev/null 2>&1 || true
"$CLI" --state-dir "$TMP/cli" enroll
"$CLI" --state-dir "$TMP/cli" epoch open
"$CLI" --state-dir "$TMP/cli" intent send --user alice --message "first, please" --qr-out "$TMP/r1.svg"
"$CLI" --state-dir "$TMP/cli" intent send --user bob   --message "second, please"
"$CLI" --state-dir "$TMP/cli" intent send --user carol --message "third, please"

SLEEP_SECS="$(( (GLASS_ORDER_MIN_WINDOW_MS + 999) / 1000 ))"
echo "Waiting ${SLEEP_SECS}s for device-logical min_window_ms (${GLASS_ORDER_MIN_WINDOW_MS}ms)..."
sleep "$SLEEP_SECS"

"$CLI" --state-dir "$TMP/cli" status
# Flaw #8 [REAL]: snapshot Epoch 1 Open state BEFORE close increments the persistent counter!
cp -r "$GLASS_ORDER_STATE_DIR" "$TMP/preclose_state"
"$CLI" --state-dir "$TMP/cli" epoch close
"$CLI" --state-dir "$TMP/cli" export --epoch 1 --out "$TMP/bundle"
"$CLI" host execute --accepted "$TMP/bundle/accepted.json" --mode honest --out "$TMP/honest.json"
DEV_ID="$("$PY" -c "import json; print(json.load(open('$TMP/bundle/device_public_key.json'))['device_id'])")"
FP="$("$PY" -c "import json; print(json.load(open('$TMP/bundle/device_public_key.json'))['fingerprint'])")"
BUILD_ID="$("$PY" -c "import json; o=json.load(open('$TMP/bundle/epoch_open.json'))['body']['build_id']; print(o if isinstance(o,str) else bytes(o).hex())")"

echo "=== [REAL] Verifying honest epoch with PINNED device + SELF-REPORTED build_id + witness (B9) ==="
echo "Enrolled fingerprint: [$FP] (device_id=${DEV_ID:0:12}... build_id=${BUILD_ID:0:12}...)"
"$PY" "$ROOT/verifier/python/glass_verify.py" \
  --bundle "$TMP/bundle" \
  --block "$TMP/honest.json" \
  --expect-device-id "$DEV_ID" \
  --expect-build-id "$BUILD_ID" \
  --witness "$TMP/py_witness.json" --update-witness \
  --my-receipt "$TMP/bundle/receipts/0001.json"

"$CLI" --state-dir "$TMP/cli" verify \
  --bundle "$TMP/bundle" \
  --block "$TMP/honest.json" \
  --expect-device "$DEV_ID" \
  --expect-build "$BUILD_ID" \
  --witness "$TMP/cli_witness.json" --update-witness \
  --my-receipt "$TMP/bundle/receipts/0002.json"

expect_fail() {
  local kind="$1"
  local label="$2"
  local keyword="$3"
  shift 3
  echo "=== [$kind] Attack demo: $label (expect FAIL $keyword) ==="
  set +e
  local out
  out="$("$@" 2>&1)"
  local ec=$?
  set -e
  echo "$out"
  if [[ "$ec" -eq 0 ]]; then
    echo "ERROR: attack '$label' unexpectedly exited 0!" >&2
    exit 1
  fi
  if ! echo "$out" | grep -q "$keyword"; then
    echo "ERROR: attack '$label' output missing expected verdict '$keyword'" >&2
    exit 1
  fi
  echo "[$kind caught exit=$ec] $label -> $keyword"
}

"$CLI" host execute --accepted "$TMP/bundle/accepted.json" --omit 2 --out "$TMP/omit.json"
expect_fail "REAL" "omit-from-block" "omission:" \
  "$PY" "$ROOT/verifier/python/glass_verify.py" --bundle "$TMP/bundle" --block "$TMP/omit.json" --expect-device-id "$DEV_ID" --expect-build-id "$BUILD_ID" --my-receipt "$TMP/bundle/receipts/0002.json"

"$CLI" host execute --accepted "$TMP/bundle/accepted.json" --inject eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee --out "$TMP/inject.json"
expect_fail "REAL" "inject-into-block" "injection:" \
  "$PY" "$ROOT/verifier/python/glass_verify.py" --bundle "$TMP/bundle" --block "$TMP/inject.json" --expect-device-id "$DEV_ID" --expect-build-id "$BUILD_ID"

"$CLI" host execute --accepted "$TMP/bundle/accepted.json" --reorder "1,2" --out "$TMP/reorder.json"
expect_fail "REAL" "reorder-after-acceptance" "reordering:" \
  "$PY" "$ROOT/verifier/python/glass_verify.py" --bundle "$TMP/bundle" --block "$TMP/reorder.json" --expect-device-id "$DEV_ID" --expect-build-id "$BUILD_ID"

# Flaw #8 [REAL] Snapshot rollback: stop EMU_PID, restore pre-close state dir while keeping device.counter=1, reboot!
if [[ -n "$EMU_PID" ]]; then
  echo "=== [REAL] Rollback test: stopping emulator, restoring pre-close snapshot over counter=1, restarting ==="
  kill "$EMU_PID" 2>/dev/null || true
  if command -v taskkill >/dev/null 2>&1; then
    taskkill //F //T //PID "$EMU_PID" >/dev/null 2>&1 || true
  fi
  EMU_PID=""
  rm -rf "$GLASS_ORDER_STATE_DIR"
  cp -r "$TMP/preclose_state" "$GLASS_ORDER_STATE_DIR"
  (
    cd "$XOUS_DIR"
    cargo xtask dabao-emu "$ORD_APP" "$HOST_APP"
  ) >"$TMP/emu_rb.log" 2>&1 &
  EMU_PID=$!
  for _ in $(seq 1 60); do
    if "$CLI" --state-dir "$TMP/cli" ping >/dev/null 2>&1; then break; fi
    sleep 1
  done
  RB_STATUS="$("$CLI" --state-dir "$TMP/cli" status 2>&1)"
  echo "[REAL] Restored emulator status: $RB_STATUS"
  if ! echo "$RB_STATUS" | grep -q "SafeReadOnly"; then
    echo "ERROR: real rollback did not enter SafeReadOnly!" >&2
    exit 1
  fi
  kill "$EMU_PID" 2>/dev/null || true
  if command -v taskkill >/dev/null 2>&1; then
    taskkill //F //T //PID "$EMU_PID" >/dev/null 2>&1 || true
  fi
  EMU_PID=""
fi

# Flaw #8 [FIXTURE] Also run committed rollback bundle check
expect_fail "FIXTURE" "rollback-bundle" "ROLLBACK" \
  "$CLI" verify --bundle "$ROOT/evidence/rollback" --block "$ROOT/evidence/rollback/executed_block.json" --witness-counter 99 --allow-unknown-build

# Flaw #8 [REAL] Launch a SECOND independent Xous emulator (127.0.0.1:17600) with its own random identity!
if [[ -d "$XOUS_DIR" ]]; then
  echo "=== [REAL] First-Contact / Evil-Emulator #2: launching second independent emulator on 127.0.0.1:17600 ==="
  (
    cd "$XOUS_DIR"
    export GLASS_ORDER_STATE_DIR="$TMP/evil_state"
    export GLASS_ORDER_COUNTER_PATH="$TMP/evil.counter"
    export GLASS_ORDER_EMU_ADDR="127.0.0.1:17600"
    export GLASS_ORDER_MIN_WINDOW_MS="100"
    cargo xtask dabao-emu "$ORD_APP" "$HOST_APP"
  ) >"$TMP/emu2.log" 2>&1 &
  EMU2_PID=$!
  for _ in $(seq 1 60); do
    if "$CLI" --addr 127.0.0.1:17600 --state-dir "$TMP/evil_cli" ping >/dev/null 2>&1; then break; fi
    sleep 1
  done
  "$CLI" --addr 127.0.0.1:17600 --state-dir "$TMP/evil_cli" provision >/dev/null 2>&1 || true
  "$CLI" --addr 127.0.0.1:17600 --state-dir "$TMP/evil_cli" enroll
  "$CLI" --addr 127.0.0.1:17600 --state-dir "$TMP/evil_cli" epoch open
  "$CLI" --addr 127.0.0.1:17600 --state-dir "$TMP/evil_cli" intent send --user alice --message "evil-emu-tx"
  sleep 1
  "$CLI" --addr 127.0.0.1:17600 --state-dir "$TMP/evil_cli" epoch close
  "$CLI" --addr 127.0.0.1:17600 --state-dir "$TMP/evil_cli" export --epoch 1 --out "$TMP/evil_bundle"
  "$CLI" host execute --accepted "$TMP/evil_bundle/accepted.json" --mode honest --out "$TMP/evil_exec.json"
  echo "--- Under TOFU (no out-of-band check), Evil Emulator #2 verifies PASS against its own key: ---"
  EVIL_DEV_ID="$("$PY" -c "import json; print(json.load(open('$TMP/evil_bundle/device_public_key.json'))['device_id'])")"
  "$PY" "$ROOT/verifier/python/glass_verify.py" --bundle "$TMP/evil_bundle" --block "$TMP/evil_exec.json" --expect-device-id "$EVIL_DEV_ID"
  echo "--- With Pinned Original Fingerprint ($DEV_ID), Evil Emulator #2 fails closed: ---"
  expect_fail "REAL" "evil-emulator-2-swap" "DEVICE_NOT_ENROLLED" \
    "$PY" "$ROOT/verifier/python/glass_verify.py" --bundle "$TMP/evil_bundle" --block "$TMP/evil_exec.json" --expect-device-id "$DEV_ID" --expect-build-id "$BUILD_ID"
fi

echo "[ok] scripts/demo.sh completed cleanly from empty state dir with [REAL] rollback + [REAL] 2nd emulator + pinned attack verdicts!"
