#!/usr/bin/env bash
set -euo pipefail

# T7.2 Chain Anchor & Chain-Only Verification Runner
# Usage:
#   bash scripts/anchor.sh --anvil --bundle evidence/valid --device-id <HEX>
#   RPC_URL=https://ethereum-sepolia-rpc.publicnode.com CONTRACT_ADDR=0x... PRIVATE_KEY=... bash scripts/anchor.sh --sepolia --bundle <DIR> --device-id <HEX>
#   bash scripts/anchor.sh --verify-only --rpc <URL> --contract <ADDR> --epoch <N> --device-id <HEX>

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

MODE="anvil"
BUNDLE="evidence/valid"
DEVICE_ID=""
RPC_URL="${RPC_URL:-}"
CONTRACT_ADDR="${CONTRACT_ADDR:-}"
EPOCH="${EPOCH:-1}"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --anvil) MODE="anvil"; shift ;;
    --sepolia) MODE="sepolia"; shift ;;
    --verify-only) MODE="verify-only"; shift ;;
    --bundle) BUNDLE="${2:-}"; shift 2 ;;
    --device-id) DEVICE_ID="${2:-}"; shift 2 ;;
    --rpc) RPC_URL="${2:-}"; shift 2 ;;
    --contract) CONTRACT_ADDR="${2:-}"; shift 2 ;;
    --epoch) EPOCH="${2:-}"; shift 2 ;;
    *) echo "Unknown arg: $1" >&2; exit 2 ;;
  esac
done

EXT=""
if [[ "${OS:-}" == "Windows_NT" || "$(uname -s)" =~ MINGW|MSYS|CYGWIN ]]; then
  EXT=".exe"
fi
CLI="$ROOT/target/release/glassctl${EXT}"
if [[ ! -x "$CLI" ]]; then
  cargo build --release --bin glassctl
fi

if [[ "$MODE" == "verify-only" ]]; then
  if [[ -z "$RPC_URL" || -z "$CONTRACT_ADDR" || -z "$DEVICE_ID" ]]; then
    echo "NOT-RUN: --verify-only requires --rpc <URL> --contract <ADDR> --device-id <HEX> (or Anvil/Sepolia run)." >&2
    exit 0
  fi
  echo "=== Chain-only verification (host dead / no bundle needed) ==="
  "$CLI" verify --rpc "$RPC_URL" --contract "$CONTRACT_ADDR" --epoch "$EPOCH" --device-id "$DEVICE_ID"
  exit 0
fi

if [[ "$MODE" == "sepolia" ]]; then
  if [[ -z "${PRIVATE_KEY:-}" || -z "$RPC_URL" || -z "$CONTRACT_ADDR" ]]; then
    echo "FAIL: Sepolia mode requires env PRIVATE_KEY (throwaway key, NEVER written to disk/repo), RPC_URL, and CONTRACT_ADDR." >&2
    exit 2
  fi
  if [[ -z "$DEVICE_ID" ]]; then
    DEVICE_ID="$(python -c "import json; print(json.load(open('$BUNDLE/device_public_key.json'))['device_id'])")"
  fi
  echo "=== Anchoring $BUNDLE to Sepolia (contract $CONTRACT_ADDR, device $DEVICE_ID) ==="
  "$CLI" host enroll-chain --rpc "$RPC_URL" --contract "$CONTRACT_ADDR" --descriptor "$BUNDLE/device_public_key.json"
  "$CLI" host post-close --rpc "$RPC_URL" --contract "$CONTRACT_ADDR" --close "$BUNDLE/close.json" --accepted "$BUNDLE/accepted.json"
  "$CLI" host execute-chain --rpc "$RPC_URL" --contract "$CONTRACT_ADDR" --epoch "$EPOCH" --block "$BUNDLE/executed_block.json"
  echo "=== Kill-the-host chain-only verification ==="
  TMP_EMPTY="$(mktemp -d)"
  trap 'rm -rf "$TMP_EMPTY"' EXIT
  (cd "$TMP_EMPTY" && "$CLI" verify --rpc "$RPC_URL" --contract "$CONTRACT_ADDR" --epoch "$EPOCH" --device-id "$DEVICE_ID")
  exit 0
fi

# Local Anvil path
if [[ -d "$HOME/.foundry/bin" ]]; then
  PATH="$PATH:$HOME/.foundry/bin"
fi
if ! command -v anvil >/dev/null 2>&1 || ! command -v forge >/dev/null 2>&1; then
  echo "NOT-RUN: foundry (anvil/forge) not installed on this host." >&2
  exit 2
fi

ANVIL_PORT=8545
ANVIL_LOG="$(mktemp)"
anvil --port "$ANVIL_PORT" >"$ANVIL_LOG" 2>&1 &
ANVIL_PID=$!
TMP_EMPTY="$(mktemp -d)"
trap 'kill "$ANVIL_PID" >/dev/null 2>&1 || true; rm -rf "$ANVIL_LOG" "$TMP_EMPTY"' EXIT
sleep 2

# Default Anvil dev account #0 key (local-only, never used on testnet/mainnet)
export PRIVATE_KEY="${PRIVATE_KEY:-0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80}"
RPC_URL="http://127.0.0.1:${ANVIL_PORT}"
DEPLOY_OUT="$(forge create --root "$ROOT/contracts" src/GlassLog.sol:GlassLog --rpc-url "$RPC_URL" --private-key "$PRIVATE_KEY" --broadcast --json --constructor-args 0x0000000000000000000000000000000000000000)"
CONTRACT_ADDR="$(python -c "import json,sys; print(json.loads(sys.argv[1])['deployedTo'])" "$DEPLOY_OUT")"

"$CLI" host enroll-chain --rpc "$RPC_URL" --contract "$CONTRACT_ADDR" --descriptor "$BUNDLE/device_public_key.json"
"$CLI" host post-close --rpc "$RPC_URL" --contract "$CONTRACT_ADDR" --close "$BUNDLE/close.json" --accepted "$BUNDLE/accepted.json"
"$CLI" host execute-chain --rpc "$RPC_URL" --contract "$CONTRACT_ADDR" --epoch "$EPOCH" --block "$BUNDLE/executed_block.json"
if [[ -z "$DEVICE_ID" ]]; then
  DEVICE_ID="$(python -c "import json; print(json.load(open('$BUNDLE/device_public_key.json'))['device_id'])")"
fi

echo "=== Kill-the-host test: verify --rpc --device-id from empty dir without bundle ==="
(cd "$TMP_EMPTY" && "$CLI" verify --rpc "$RPC_URL" --contract "$CONTRACT_ADDR" --epoch "$EPOCH" --device-id "$DEVICE_ID")
