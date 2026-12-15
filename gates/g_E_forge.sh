#!/usr/bin/env bash
# g_E: the on-chain contract logic (Foundry). Skips cleanly when Foundry is absent,
#      because the contract is an optional part of the demo, not of the device.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
OUT="${OUT:-$ROOT/target/gates}"
mkdir -p "$OUT"
LOG="$OUT/g_E_forge.log"
FORGE_EXTRA=(); [[ "${GLASS_OFFLINE:-0}" == "1" ]] && FORGE_EXTRA=(--offline)

# Foundry installs to ~/.foundry/bin, which is often not on PATH.
if ! command -v forge >/dev/null 2>&1; then
  for cand in "$HOME/.foundry/bin" "$USERPROFILE/.foundry/bin"; do
    if [[ -x "$cand/forge" || -x "$cand/forge.exe" ]]; then
      PATH="$cand:$PATH"
      export PATH
      break
    fi
  done
fi

if ! command -v forge >/dev/null 2>&1; then
  echo "SKIP: forge not found (install Foundry: https://book.getfoundry.sh/getting-started/installation)"
  exit 77
fi

{
  echo "=== g_E FOUNDRY GATE ==="
  echo "forge: $(command -v forge)"
  cd "$ROOT/contracts"
  forge test -vvv "${FORGE_EXTRA[@]}"
  echo "PASS: GlassLog.sol contract suite passed"
} >"$LOG" 2>&1
echo "EVIDENCE: $LOG"
