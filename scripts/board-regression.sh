#!/usr/bin/env bash
set -euo pipefail

# Read-only physical Dabao regression script (0 counter burn, 0 flash writes).
# Requires physical Dabao (VID 1d50 / PID 6197) plugged into USB HID.

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

EXT=""
if [[ "${OS:-}" == "Windows_NT" || "$(uname -s)" =~ MINGW|MSYS|CYGWIN ]]; then
  EXT=".exe"
fi

EXPECTED_DEVICE_ID="${GLASS_DEVICE_ID:-}"
while [[ $# -gt 0 ]]; do
  case "$1" in
    --device-id)
      EXPECTED_DEVICE_ID="${2:-}"
      shift 2
      ;;
    *)
      echo "FAIL: unknown argument: $1" >&2
      exit 2
      ;;
  esac
done

CLI="${GLASSCTL_BIN:-}"
if [[ -z "$CLI" ]] && command -v glassctl >/dev/null 2>&1; then
  CLI="$(command -v glassctl)"
fi
if [[ -z "$CLI" ]]; then
  CLI="$ROOT/target/release/glassctl${EXT}"
  if [[ ! -x "$CLI" ]]; then
    cargo build --release --bin glassctl
  fi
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

TMP="$(mktemp -d)"
if command -v cygpath >/dev/null 2>&1; then
  TMP="$(cygpath -m "$TMP")"
fi
trap 'rm -rf "$TMP"' EXIT

echo "=== 1. Optional: show a saved boot1 audit record (DEVELOPER MODE disclosure) ==="
if [[ -n "${GLASS_BOARD_AUDIT:-}" && -f "${GLASS_BOARD_AUDIT}" ]]; then
  grep -E "DEVELOPER|GH52HY|boot1" "$GLASS_BOARD_AUDIT" || true
else
  echo "   (set GLASS_BOARD_AUDIT=<file with saved glassctl --hid audit output> to print it here)"
fi

echo "=== 2. USB HID ping & baseline status (read-only; nothing is written) ==="
"$CLI" --hid --state-dir "$TMP/cli" ping
"$CLI" --hid --state-dir "$TMP/cli" enroll >/dev/null
STATUS_BEFORE="$("$CLI" --hid --state-dir "$TMP/cli" status)"
printf '%s\n' "$STATUS_BEFORE" >&2

LATEST_EPOCH="$(echo "$STATUS_BEFORE" | sed -n 's/.*epoch=\([0-9][0-9]*\).*/\1/p' | head -n1)"
if [[ -z "$LATEST_EPOCH" || "$LATEST_EPOCH" -lt 1 ]]; then
  echo "FAIL: no closed epoch present on board status: $STATUS_BEFORE" >&2
  exit 1
fi

echo "=== 3. Export latest closed epoch (epoch=$LATEST_EPOCH) & verify pinned ==="
"$CLI" --hid --state-dir "$TMP/cli" export --epoch "$LATEST_EPOCH" --out "$TMP/ep_latest"
PREV_ARG=()
if [[ "$LATEST_EPOCH" -ge 2 ]]; then
  "$CLI" --hid --state-dir "$TMP/cli" export --epoch "$((LATEST_EPOCH - 1))" --out "$TMP/ep_prev"
  PREV_ARG=(--prev-close "$TMP/ep_prev/close.json")
fi

"$CLI" host execute --accepted "$TMP/ep_latest/accepted.json" --mode honest --out "$TMP/honest.json"
DEV_ID="$("$PY" -c "import json; print(json.load(open('$TMP/ep_latest/device_public_key.json'))['device_id'])")"
if [[ -z "$EXPECTED_DEVICE_ID" ]]; then
  echo "FAIL: GLASS_DEVICE_ID (or --device-id) is required; saw device_id=$DEV_ID" >&2
  exit 1
fi
if [[ "$DEV_ID" != "$EXPECTED_DEVICE_ID" ]]; then
  echo "FAIL: device_id mismatch: expected $EXPECTED_DEVICE_ID, saw $DEV_ID" >&2
  exit 1
fi
"$PY" "$ROOT/verifier/python/glass_verify.py" \
  "$TMP/ep_latest" \
  "$TMP/honest.json" \
  --expect-device-id "$EXPECTED_DEVICE_ID" \
  "${PREV_ARG[@]}"

echo "=== 4. Read-only receipt check (GET_RECEIPT) & zero journal growth ==="
FIRST_TX="$("$PY" -c "import json; print(json.load(open('$TMP/ep_latest/accepted.json'))[0]['tx_id'])")"
"$CLI" --hid --state-dir "$TMP/cli" intent get --tx-id "$FIRST_TX"

STATUS_AFTER="$("$CLI" --hid --state-dir "$TMP/cli" status)"
echo "Status after: $STATUS_AFTER"
if [[ "$STATUS_BEFORE" != "$STATUS_AFTER" ]]; then
  echo "FAIL: status changed during read-only regression!" >&2
  exit 1
fi
echo "[PASS] Read-only board regression complete (0 counter burn, 0 journal growth). Record the result in docs/VERIFICATION-STATUS.md."
