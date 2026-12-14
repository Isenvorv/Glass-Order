#!/usr/bin/env bash
set -euo pipefail

# Idempotently applies glass-order's pinned Dabao patches to ../xous-core (commit d1d4b9bca).
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
XOUS_DIR="${1:-$(cd "$ROOT/.." && pwd)/xous-core}"
PATCH="$ROOT/patches/0001-xous-core-dabao.patch"
EXPECTED_REV="d1d4b9bca"

if [[ ! -e "$XOUS_DIR/.git" ]]; then
  echo "[FAIL] xous-core git repository not found at $XOUS_DIR" >&2
  exit 1
fi

CUR_REV="$(git -C "$XOUS_DIR" rev-parse --short HEAD)"
if [[ "$CUR_REV" != "$EXPECTED_REV"* ]]; then
  echo "[warn] xous-core is at $CUR_REV (expected $EXPECTED_REV)" >&2
fi

if git -c core.autocrlf=false -C "$XOUS_DIR" apply --reverse --check "$PATCH" >/dev/null 2>&1; then
  echo "[ok] xous-core patch already applied at $CUR_REV"
  exit 0
fi

git -c core.autocrlf=false -C "$XOUS_DIR" apply --check "$PATCH"
git -c core.autocrlf=false -C "$XOUS_DIR" apply "$PATCH"
echo "[ok] applied $(basename "$PATCH") to $XOUS_DIR ($CUR_REV)"
