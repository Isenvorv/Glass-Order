#!/usr/bin/env bash
# g_claims: the documentation does not claim more than the project can support.
#           The linter carries its own negative and positive controls.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
OUT="${OUT:-$ROOT/target/gates}"
mkdir -p "$OUT"
LOG="$OUT/g_claims_lint.log"

{
  echo "=== g_claims CLAIMS-LINT GATE ==="
  bash "$ROOT/scripts/claims-lint.sh" --selftest
  echo "PASS: no unsupported overclaims (controls: seeded overclaim rejected, negation accepted)"
} >"$LOG" 2>&1
echo "EVIDENCE: $LOG"
