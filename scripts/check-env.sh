#!/usr/bin/env bash
# Glass Order environment check (bash twin of scripts/check-env.ps1).
#
#   scripts/check-env.sh          # report and exit non-zero on a hard failure
#   scripts/check-env.sh --soft   # never exit non-zero (advice only)
set -uo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
SOFT=0
[[ "${1:-}" == "--soft" ]] && SOFT=1
FAIL=0
WARN=0

ok()   { echo "[OK]   $*"; }
warn() { echo "[WARN] $*"; WARN=$((WARN + 1)); }
bad()  { echo "[FAIL] $*"; FAIL=$((FAIL + 1)); }
note() { echo "[INFO] $*"; }

have() { command -v "$1" >/dev/null 2>&1; }

echo "=== Glass Order environment check ==="
echo "repo: $ROOT"
note "$(uname -s -r 2>/dev/null || echo 'unknown platform')"

# --- Foundry lives in ~/.foundry/bin and is often not on PATH ---------------
if ! have forge; then
  for cand in "$HOME/.foundry/bin" "$USERPROFILE/.foundry/bin"; do
    if [[ -x "$cand/forge" || -x "$cand/forge.exe" ]]; then
      PATH="$cand:$PATH"; export PATH
      note "added $cand to PATH for this check"
      break
    fi
  done
fi

# --- required tools --------------------------------------------------------
for tool in cargo rustc rustup git; do
  if have "$tool"; then ok "$tool -> $(command -v "$tool")"
  else bad "missing required tool: $tool (install Rust: https://rustup.rs)"; fi
done

# --- optional tools --------------------------------------------------------
for tool in node python3 python forge anvil cast; do
  if have "$tool"; then ok "$tool -> $(command -v "$tool")"
  else warn "optional tool not found: $tool"; fi
done

# --- python that actually imports cryptography ------------------------------
PY=""
for cand in "$ROOT/verifier/python/.venv/bin/python" "$ROOT/verifier/python/.venv/Scripts/python.exe" python3 python; do
  if have "$cand" && "$cand" -c "import cryptography" >/dev/null 2>&1; then PY="$cand"; break; fi
done
if [[ -n "$PY" ]]; then
  ok "python with cryptography -> $PY ($("$PY" -c 'import sys; print(sys.version.split()[0])' 2>/dev/null))"
  if "$PY" -m pytest --version >/dev/null 2>&1; then ok "pytest available"
  else warn "pytest missing: $PY -m pip install -e '$ROOT/verifier/python[dev]'"; fi
else
  bad "no Python with the 'cryptography' package (needed by the independent verifier)"
  bad "    fix: python -m pip install -e '$ROOT/verifier/python[dev]'"
fi
# The Microsoft Store stub is named python3 but cannot import anything.
for stub in python3 python; do
  p="$(command -v "$stub" 2>/dev/null || true)"
  case "$p" in *WindowsApps*) warn "$stub resolves to the Microsoft Store stub: $p (use 'python' or a venv)";; esac
done

# --- riscv targets ---------------------------------------------------------
if have rustup; then
  INSTALLED="$(rustup target list --installed 2>/dev/null || true)"
  for t in riscv32imac-unknown-xous-elf riscv32imac-unknown-none-elf; do
    case "$INSTALLED" in
      *"$t"*) ok "rustup target installed: $t" ;;
      *) warn "rustup target missing: $t  (rustup target add $t)" ;;
    esac
  done
fi

# --- sibling xous-core -----------------------------------------------------
XOUS_DIR="${GLASS_XOUS_DIR:-$(cd "$ROOT/.." && pwd)/xous-core}"
if [[ -d "$XOUS_DIR/.git" ]]; then
  ok "sibling xous-core -> $XOUS_DIR ($(git -C "$XOUS_DIR" rev-parse --short HEAD 2>/dev/null))"
  if grep -q 'GLASS_ORDERER_PID' "$XOUS_DIR/libs/bao1x-api/src/lib.rs" 2>/dev/null; then
    ok "xous-core patch 0001 applied (GLASS_ORDERER_PID present)"
  else
    warn "xous-core patch 0001 may not be applied: bash patches/apply-patches.sh \"$XOUS_DIR\""
  fi
  if grep -q 'has_windows_drive_prefix' "$XOUS_DIR/xtask/src/builder.rs" 2>/dev/null; then
    ok "xous-core patch 0002 applied (drive-letter app paths handled)"
  else
    warn "xous-core patch 0002 not applied (absolute Windows app paths can be dropped)"
  fi
elif [[ -d "$XOUS_DIR" ]]; then
  warn "xous-core at $XOUS_DIR is not a git checkout"
else
  warn "no sibling xous-core at $XOUS_DIR (needed for the hosted emulator, not for the host tests)"
  warn "    git clone https://github.com/betrusted-io/xous-core \"$XOUS_DIR\""
fi

# --- Linux specifics ------------------------------------------------------
if [[ "$(uname -s)" == "Linux" ]]; then
  if pkg-config --exists libudev 2>/dev/null; then ok "libudev visible to pkg-config"
  else bad "libudev.pc not found: glassctl -> hidapi needs libudev-dev and pkg-config"; fi
  if [[ -e /dev/hidraw0 ]]; then ok "hidraw devices present"
  else warn "no /dev/hidraw* yet (only needed for a physical board over USB HID)"; fi
fi

# --- Git Bash note on Windows ---------------------------------------------
if [[ "${OS:-}" == "Windows_NT" || "$(uname -s)" =~ MINGW|MSYS|CYGWIN ]]; then
  ok "running under bash on Windows"
else
  if have powershell.exe && [[ -f "$ROOT/play.ps1" ]]; then
    note "on Windows you can also use PowerShell: .\\play.ps1"
  fi
fi

echo ""
if [[ "$FAIL" -gt 0 ]]; then
  echo "RESULT: $FAIL failure(s), $WARN warning(s)."
  [[ "$SOFT" == "1" ]] && exit 0
  exit 1
fi
echo "RESULT: environment ready ($WARN warning(s)); run ./play.sh or .\\play.ps1"
