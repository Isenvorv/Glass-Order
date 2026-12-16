#!/usr/bin/env bash
# Reproducible first-time setup for Glass Order.
#
#   ./scripts/bootstrap.sh [path-to-xous-core]
#
# 1. checks the Rust toolchain and the RISC-V Xous target
# 2. clones/checks out the pinned xous-core revision next to this repo
# 3. applies the Glass Order patches (patches/apply-patches.sh, idempotent)
# 4. reports which optional tools are missing
#
# Everything it touches is outside this repository: it never edits your tree.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
XOUS_DIR="${1:-$(cd "$ROOT/.." && pwd)/xous-core}"
XOUS_REV="d1d4b9bca6300468f9c1392ec8696820c2778da8"
XOUS_URL="https://github.com/betrusted-io/xous-core"

fail=0
note() { printf '%s\n' "$*"; }
ok()   { printf '[ok]   %s\n' "$*"; }
warn() { printf '[warn] %s\n' "$*"; }
bad()  { printf '[FAIL] %s\n' "$*"; fail=1; }

# --- 1. toolchain ---------------------------------------------------------
if command -v cargo >/dev/null 2>&1; then
  ok "cargo ($(cargo --version | cut -d' ' -f2))"
else
  bad "cargo not found - install Rust: https://rustup.rs"
fi

if command -v rustup >/dev/null 2>&1; then
  if rustup target list --installed 2>/dev/null | grep -q "riscv32"; then
    ok "riscv32 target installed ($(rustup target list --installed | grep 'riscv32' | tr '\n' ' '))"
  else
    warn "no riscv32 target installed - add the Xous target (see xous-core docs, e.g. 'rustup target add riscv32imac-unknown-none-elf')"
  fi
else
  warn "rustup not found - cannot check the riscv32 target"
fi

for t in python3 node git; do
  command -v "$t" >/dev/null 2>&1 && ok "$t" || warn "$t not found (needed by the verifiers / web tests)"
done
for t in forge anvil; do
  command -v "$t" >/dev/null 2>&1 && ok "$t" || warn "$t not found (Foundry is only needed for the contract suite)"
done

# --- 2. pinned xous-core checkout ----------------------------------------
if [[ ! -e "$XOUS_DIR/.git" ]]; then
  note "cloning $XOUS_URL -> $XOUS_DIR"
  git clone "$XOUS_URL" "$XOUS_DIR"
fi

if [[ -n "$(git -C "$XOUS_DIR" status --porcelain)" ]]; then
  warn "$XOUS_DIR has local changes; refusing to switch revisions"
  warn "commit or stash them, or pass a different checkout path"
  fail=1
else
  git -C "$XOUS_DIR" fetch --quiet origin "$XOUS_REV" || true
  git -C "$XOUS_DIR" checkout --quiet "$XOUS_REV"
  ok "xous-core at $(git -C "$XOUS_DIR" rev-parse --short HEAD) (pinned ${XOUS_REV:0:9})"
fi

# --- 3. patches ----------------------------------------------------------
if [[ $fail -eq 0 ]]; then
  "$ROOT/patches/apply-patches.sh" "$XOUS_DIR"
else
  warn "skipping patch application until the checkout is usable"
fi

# --- 4. next steps -------------------------------------------------------
cat <<EOF

Next steps:
  cd "$ROOT"
  cargo test --workspace --release          # host suites
  ./play.sh                                # or .\\play.ps1 on Windows

Docs: docs/setup.md, docs/TROUBLESHOOTING.md, docs/VERIFICATION-STATUS.md
EOF

exit "$fail"
