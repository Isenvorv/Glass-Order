#!/usr/bin/env bash
# ==============================================================================
#  Glass Order - one-command launcher
# ==============================================================================
#
#  What it does, in order:
#    1. builds `glassctl` if it is missing (first run only)
#    2. builds the hosted device apps (`ordererd` + `hostlink`) if they are missing
#    3. starts the Xous hosted emulator on 127.0.0.1:7600, if a sibling xous-core
#       checkout exists - otherwise says so and opens browser-only mode
#    4. waits for the device to answer PING, `provision`s and `enroll`s it
#    5. prints the tokenized URL and opens it
#    6. runs `glassctl serve` in the foreground (Ctrl-C stops everything)
#
#  EVERYTHING binds to 127.0.0.1. Nothing is uploaded anywhere.
#
#  Usage:
#      ./play.sh                     # emulator (if available) + bridge + browser
#      GLASS_MODE=sim ./play.sh      # browser toy only, no device at all
#      GLASS_HID=1  ./play.sh        # drive a physical Dabao board over USB HID
#      GLASS_NO_BROWSER=1 ./play.sh  # do not auto-open a browser
#      ./play.sh --help
#
#  Environment:
#      GLASS_PORT            bridge port                        (default 8787)
#      GLASS_ADDR            device address for the emulator    (default 127.0.0.1:7600)
#      GLASS_STATE_DIR       scratch state + logs               (default ./.tmp_play_state)
#      GLASS_XOUS_DIR        path to the sibling xous-core      (default ../xous-core)
#      GLASS_MODE            auto | emu | sim                   (default auto)
#      GLASS_HID             1 = physical board instead of the emulator
#      GLASS_READ_ONLY       1 = bridge refuses every mutation
#      GLASS_BRIDGE_TOKEN    fixed bearer token (default: random)
#      GLASS_ORDER_MIN_WINDOW_MS   device-logical minimum epoch window
#
#  Prerequisites: bash, cargo, and (recommended) python3.
#  Full list + troubleshooting: docs/setup.md, docs/TROUBLESHOOTING.md
# ==============================================================================

set -euo pipefail

usage() {
  # Print the header comment block (everything after the shebang, up to `set`).
  awk 'NR>1 { if ($0 ~ /^set -euo/) exit; sub(/^# ?/, ""); print }' "${BASH_SOURCE[0]:-$0}"
  exit 0
}

for arg in "$@"; do
  case "$arg" in
    -h|--help) usage ;;
    *) echo "[error] unknown argument: $arg (try --help)" >&2; exit 2 ;;
  esac
done

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]:-$0}")" && pwd)"
PORT="${GLASS_PORT:-8787}"
ADDR="${GLASS_ADDR:-127.0.0.1:7600}"
STATE_DIR="${GLASS_STATE_DIR:-$ROOT/.tmp_play_state}"
READ_ONLY="${GLASS_READ_ONLY:-0}"
MODE="${GLASS_MODE:-auto}"
HID="${GLASS_HID:-0}"
NO_BROWSER="${GLASS_NO_BROWSER:-0}"
XOUS_DIR="${GLASS_XOUS_DIR:-$(cd "$ROOT/.." && pwd)/xous-core}"
EMU_LOG="$STATE_DIR/emulator.log"

if [[ ! -f "$ROOT/scripts/lib-paths.sh" ]]; then
  echo "[error] scripts/lib-paths.sh is missing: this is not a complete checkout." >&2
  exit 1
fi
# shellcheck source=scripts/lib-paths.sh
. "$ROOT/scripts/lib-paths.sh"

mkdir -p "$STATE_DIR"

# ---------------------------------------------------------------- platform ----
EXT="$(glass_ext)"

# ------------------------------------------------------------------- token ----
# The bridge token is a CSRF/bearer secret for a loopback-only server. A random
# one is generated each run; `?token=` in the query string is deliberately
# rejected by the bridge, so the token is only ever shown in the URL fragment.
try_python() {
  command -v "$1" >/dev/null 2>&1 || return 1
  "$1" -c 'import secrets; print(secrets.token_hex(16))' 2>/dev/null || return 1
}
gen_token() {
  local t
  if t="$(try_python python3)"; then printf '%s' "$t"; return; fi
  if t="$(try_python python)";  then printf '%s' "$t"; return; fi
  if command -v openssl >/dev/null 2>&1; then openssl rand -hex 16; return; fi
  # Last resort: fixed but printed, and the server is still loopback-only.
  printf 'localdemo0123456789abcdef01234567'
}
TOKEN="${GLASS_BRIDGE_TOKEN:-$(gen_token)}"

# ------------------------------------------------------------------- build ----
GLASSCTL="$ROOT/target/release/glassctl${EXT}"
if [[ ! -x "$GLASSCTL" ]]; then
  echo "[build] glassctl not built yet; building it (first run only, a few minutes)..."
  if ! ( cd "$ROOT" && cargo build --release --bin glassctl ); then
    echo "" >&2
    echo "[error] cargo build failed." >&2
    echo "        Linux: glassctl -> hidapi -> hidraw, so install libudev-dev and pkg-config." >&2
    echo "        See docs/LINUX_BUILD.md and docs/TROUBLESHOOTING.md." >&2
    exit 1
  fi
fi

# Global glassctl flags (device selection + state dir).
GLASS_ARGS=(--state-dir "$STATE_DIR/cli")
if [[ "$HID" == "1" ]]; then
  GLASS_ARGS=(--hid "${GLASS_ARGS[@]}")
else
  GLASS_ARGS=(--addr "$ADDR" "${GLASS_ARGS[@]}")
fi

dev_reachable() { "$GLASSCTL" "${GLASS_ARGS[@]}" ping >/dev/null 2>&1; }

# ----------------------------------------------------------------- cleanup ----
EMU_PID=""
cleanup() {
  if [[ -n "$EMU_PID" ]] && kill -0 "$EMU_PID" 2>/dev/null; then
    kill "$EMU_PID" 2>/dev/null || true
    wait "$EMU_PID" 2>/dev/null || true
  fi
}
trap cleanup EXIT INT TERM

# ------------------------------------------------------- emulator start-up ----
# App paths handed to `cargo xtask dabao-emu` come from scripts/lib-paths.sh, which
# prefers a path relative to the xous-core checkout (that form works for any
# checkout name) and falls back to an absolute one. Absolute Windows paths need
# patches/0002-xous-core-xtask-app-paths.patch: without it a drive letter is parsed
# as "name:path", two apps collapse onto one name, and one is silently dropped.
repo_sibling_relative() {
  glass_app_path "$ROOT" "$XOUS_DIR" "$1"
}

apps_built() {
  [[ -x "$ROOT/firmware/target/release/ordererd${EXT}" && -x "$ROOT/firmware/target/release/hostlink${EXT}" ]]
}

start_emulator() {
  local ord host
  ord="$(repo_sibling_relative ordererd)"
  host="$(repo_sibling_relative hostlink)"
  echo "[info] Starting hosted Xous emulator (dabao-emu) with ordererd + hostlink..."
  echo "[info]   device address: $ADDR"
  echo "[info]   emulator log:   $EMU_LOG"
  (
    cd "$XOUS_DIR"
    # hostlink reads GLASS_ORDER_EMU_ADDR; ordererd reads GLASS_ORDER_STATE_DIR and
    # GLASS_ORDER_MIN_WINDOW_MS. Keep these names in sync with the firmware.
    export GLASS_ORDER_EMU_ADDR="$ADDR"
    export GLASS_ORDER_STATE_DIR="$STATE_DIR/dev"
    export GLASS_ORDER_MIN_WINDOW_MS="${GLASS_ORDER_MIN_WINDOW_MS:-500}"
    cargo xtask dabao-emu "$ord" "$host"
  ) >"$EMU_LOG" 2>&1 &
  EMU_PID=$!
}

emu_failed_hint() {
  echo "" >&2
  echo "[warn] The emulator did not answer PING on $ADDR within 40s." >&2
  if [[ -f "$EMU_LOG" ]]; then
    echo "       Last lines of $EMU_LOG:" >&2
    tail -n 15 "$EMU_LOG" 2>/dev/null | sed 's/^/         /' >&2 || true
  fi
  echo "       Most common causes:" >&2
  echo "         1. xous-core is missing patches/0002 (absolute app paths collapse) ->" >&2
  echo "            bash patches/apply-patches.sh \"$XOUS_DIR\"" >&2
  echo "         2. something else already owns $ADDR (change GLASS_ADDR)." >&2
  echo "       Continuing anyway: the bridge still serves browser-only mode." >&2
  echo "" >&2
}

SIM_FALLBACK=0
if [[ "$HID" == "1" ]]; then
  echo "[info] GLASS_HID=1: driving a physical Dabao board over USB HID."
elif [[ "$MODE" == "sim" ]]; then
  echo "[info] GLASS_MODE=sim: browser-only simulation, no device."
  SIM_FALLBACK=1
elif dev_reachable; then
  echo "[info] Reusing the device already answering on $ADDR."
elif [[ ! -d "$XOUS_DIR" ]]; then
  echo "[warn] No sibling xous-core checkout at: $XOUS_DIR"
  echo "       The hosted emulator needs one:"
  echo "         git clone https://github.com/betrusted-io/xous-core \"$XOUS_DIR\""
  echo "         bash \"$ROOT/patches/apply-patches.sh\" \"$XOUS_DIR\""
  echo "       (or point GLASS_XOUS_DIR at an existing checkout.)"
  echo "       Continuing in browser-only SIMULATED mode."
  SIM_FALLBACK=1
else
  if ! apps_built; then
    echo "[build] Hosted device apps missing; building ordererd + hostlink for the host..."
    ( cd "$ROOT/firmware" && cargo build --release --bin ordererd --bin hostlink ) || {
      echo "[warn] Could not build the hosted apps; continuing in browser-only mode." >&2
      SIM_FALLBACK=1
    }
  fi
  if [[ "$SIM_FALLBACK" == "0" ]]; then
    start_emulator
    echo "[info] Waiting for device PING..."
    READY=0
    for _ in $(seq 1 40); do
      if dev_reachable; then READY=1; break; fi
      # If the emulator dies early there is no point waiting the full 40s.
      if [[ -n "$EMU_PID" ]] && ! kill -0 "$EMU_PID" 2>/dev/null; then break; fi
      sleep 1
    done
    if [[ "$READY" == "1" ]]; then
      "$GLASSCTL" "${GLASS_ARGS[@]}" provision >/dev/null 2>&1 || true
      if ! "$GLASSCTL" "${GLASS_ARGS[@]}" enroll; then
        echo "[warn] Enrollment failed; the UI will offer to retry from the browser." >&2
      fi
    else
      SIM_FALLBACK=1
      emu_failed_hint
    fi
  fi
fi

# ------------------------------------------------------------------- URL ------
URL="http://127.0.0.1:${PORT}/#token=${TOKEN}"
[[ "$READ_ONLY" == "1" ]] && URL="http://127.0.0.1:${PORT}/?judge=1#token=${TOKEN}"
# `?token=` is rejected by the bridge on purpose: the token stays in the fragment
# so it is never sent to the server, only to the UI that already has it.
echo ""

if [[ "$SIM_FALLBACK" == "1" ]]; then
  echo "  Open in browser (browser-only simulation): $URL"
else
  echo "  Open in browser (live device):             $URL"
fi
echo ""
echo "  Ctrl-C stops the bridge and the emulator."
echo ""

if [[ "$NO_BROWSER" != "1" ]]; then
  if command -v cmd.exe >/dev/null 2>&1; then
    cmd.exe /c start "" "$URL" >/dev/null 2>&1 || true
  elif command -v xdg-open >/dev/null 2>&1; then
    xdg-open "$URL" >/dev/null 2>&1 || true
  elif command -v open >/dev/null 2>&1; then
    open "$URL" >/dev/null 2>&1 || true
  fi
fi

EXTRA_FLAGS=()
[[ "$READ_ONLY" == "1" ]] && EXTRA_FLAGS+=(--read-only)

exec "$GLASSCTL" "${GLASS_ARGS[@]}" serve \
  --port "$PORT" \
  --web-dir "$ROOT/web" \
  --repo-root "$ROOT" \
  --token "$TOKEN" \
  "${EXTRA_FLAGS[@]}"
