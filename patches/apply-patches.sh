#!/usr/bin/env bash
set -euo pipefail

# Idempotently applies the pinned Glass Order Dabao patches to ../xous-core
# (commit d1d4b9bca). Patches are applied in file-name order:
#   0001-xous-core-dabao.patch        - the Dabao/Xous integration itself
#   0002-xous-core-xtask-app-paths.patch - `cargo xtask` app-path parsing fix
#                                          (absolute Windows paths used to be
#                                          mis-parsed and silently deduplicated away)
#   0003-xous-core-bounded-i2c-udma.patch - bounded UDMA wait in the I2C HAL: a
#                                          stuck bus used to hang the single
#                                          threaded HAL server (and with it the
#                                          one-way counter and TRNG) forever
#   0004-xous-core-bounded-u2f-tx.patch   - bounded IRQ wait in the USB HID Tx
#                                          path: a stalled IN endpoint used to
#                                          spin the USB service thread forever,
#                                          wedging every HID caller (hostlink
#                                          included) permanently
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
XOUS_DIR="${1:-$(cd "$ROOT/.." && pwd)/xous-core}"
EXPECTED_REV="d1d4b9bca"

if [[ ! -e "$XOUS_DIR/.git" ]]; then
  echo "[FAIL] xous-core git repository not found at $XOUS_DIR" >&2
  echo "       Clone it first: git clone https://github.com/betrusted-io/xous-core \"$XOUS_DIR\"" >&2
  exit 1
fi

CUR_REV="$(git -C "$XOUS_DIR" rev-parse --short HEAD)"
if [[ "$CUR_REV" != "$EXPECTED_REV"* ]]; then
  echo "[warn] xous-core is at $CUR_REV (expected $EXPECTED_REV); patches may not apply" >&2
fi

STATUS=0
for PATCH in "$ROOT"/patches/[0-9]*.patch; do
  NAME="$(basename "$PATCH")"
  if git -c core.autocrlf=false -C "$XOUS_DIR" apply --reverse --check "$PATCH" >/dev/null 2>&1; then
    echo "[ok] $NAME already applied"
    continue
  fi
  if git -c core.autocrlf=false -C "$XOUS_DIR" apply --check "$PATCH" >/dev/null 2>&1; then
    git -c core.autocrlf=false -C "$XOUS_DIR" apply "$PATCH"
    echo "[ok] applied $NAME to $XOUS_DIR ($CUR_REV)"
  else
    echo "[FAIL] $NAME does not apply to $XOUS_DIR ($CUR_REV)" >&2
    echo "       The checkout must be at $EXPECTED_REV with the earlier patches applied." >&2
    echo "       Re-check with: git -C \"$XOUS_DIR\" status --porcelain" >&2
    STATUS=1
  fi
done
exit "$STATUS"
