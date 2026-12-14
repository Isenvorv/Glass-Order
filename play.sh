#!/usr/bin/env bash
set -euo pipefail

# One-command launcher for The Honesty Machine (bridge + emulator fallback to static server)
ROOT="$(cd "$(dirname "$0")" && pwd)"
PORT="${GLASS_PORT:-8787}"
ADDR="${GLASS_ADDR:-127.0.0.1:7600}"
STATE_DIR="${GLASS_STATE_DIR:-$ROOT/.tmp_play_state}"
READ_ONLY="${GLASS_READ_ONLY:-0}"
TOKEN="${GLASS_BRIDGE_TOKEN:-$(python3 -c 'import secrets; print(secrets.token_hex(16))' 2>/dev/null || echo 'localdemo12345678')}"

mkdir -p "$STATE_DIR"

EXT=""
if [[ "${OS:-}" == "Windows_NT" || "$(uname -s)" =~ MINGW|MSYS|CYGWIN ]]; then
  EXT=".exe"
fi

GLASSCTL="$ROOT/target/release/glassctl${EXT}"
if [[ ! -x "$GLASSCTL" ]]; then
  echo "[info] Building glassctl release binary..."
  (cd "$ROOT" && cargo build --release --bin glassctl)
fi

EMU_PID=""
cleanup() {
  if [[ -n "$EMU_PID" ]]; then
    kill "$EMU_PID" 2>/dev/null || true
  fi
}
trap cleanup EXIT

XOUS_DIR="$(cd "$ROOT/.." && pwd)/xous-core"
ORD_BIN="$ROOT/firmware/target/release/ordererd${EXT}"
HOST_BIN="$ROOT/firmware/target/release/hostlink${EXT}"

if [[ -d "$XOUS_DIR" && -x "$ROOT/firmware/target/release/ordererd${EXT}" ]] || \
   ( [[ -d "$XOUS_DIR" ]] && (cd "$ROOT/firmware" && cargo build --release >/dev/null 2>&1) ); then
  echo "[info] Launching hosted Xous emulator (dabao-emu) with ordererd + hostlink..."
  (
    cd "$XOUS_DIR"
    export GLASS_ORDER_HOSTLINK_LISTEN="$ADDR"
    export GLASS_ORDER_STATE_DIR="$STATE_DIR/dev"
    export GLASS_ORDER_MIN_WINDOW_MS="${GLASS_ORDER_MIN_WINDOW_MS:-500}"
    export GLASS_ORDER_ALLOW_DEV_RESET=1
    cargo xtask dabao-emu "../glass-order/firmware/target/release/ordererd${EXT}" "../glass-order/firmware/target/release/hostlink${EXT}" >/tmp/glass-play-emu.log 2>&1
  ) &
  EMU_PID=$!

  echo "[info] Waiting for device PING..."
  READY=0
  for _ in $(seq 1 40); do
    if "$GLASSCTL" --addr "$ADDR" --state-dir "$STATE_DIR/cli" ping >/dev/null 2>&1; then
      READY=1
      break
    fi
    sleep 1
  done
  if [[ "$READY" == "1" ]]; then
    "$GLASSCTL" --addr "$ADDR" --state-dir "$STATE_DIR/cli" provision >/dev/null 2>&1 || true
    "$GLASSCTL" --addr "$ADDR" --state-dir "$STATE_DIR/cli" enroll
  else
    echo "[warn] Emulator did not answer in time; bridge still launches (UI falls back gracefully if un-enrolled)."
  fi
else
  echo "[info] Xous hosted emulator unavailable; opening Honesty Machine in SIMULATED mode."
fi

URL="http://127.0.0.1:${PORT}/#token=${TOKEN}"
if [[ "$READ_ONLY" == "1" ]]; then
  URL="http://127.0.0.1:${PORT}/?judge=1#token=${TOKEN}"
fi
echo ""
echo "  Open in browser: $URL"
echo ""

# Best-effort browser open (does not fail headless CI)
if command -v cmd.exe >/dev/null 2>&1; then
  cmd.exe /c start "" "$URL" >/dev/null 2>&1 || true
elif command -v xdg-open >/dev/null 2>&1; then
  xdg-open "$URL" >/dev/null 2>&1 || true
elif command -v open >/dev/null 2>&1; then
  open "$URL" >/dev/null 2>&1 || true
fi

EXTRA_FLAGS=()
if [[ "$READ_ONLY" == "1" ]]; then
  EXTRA_FLAGS+=(--read-only)
fi

exec "$GLASSCTL" --addr "$ADDR" --state-dir "$STATE_DIR/cli" serve \
  --port "$PORT" \
  --web-dir "$ROOT/web" \
  --repo-root "$ROOT" \
  --token "$TOKEN" \
  "${EXTRA_FLAGS[@]}"
