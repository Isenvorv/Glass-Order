#!/usr/bin/env bash
# Run the gate suite. Each gate is an independent script that writes a log to
# target/gates/ and prints its evidence path.
#
#   scripts/gates.sh                 # run everything
#   scripts/gates.sh g_A g_emu       # run matching gates
#   GLASS_OFFLINE=1 scripts/gates.sh # pass --offline to cargo
#
# Exit codes: 0 = every gate passed (skips allowed), 1 = at least one failure.
set -uo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
OUT="${OUT:-$ROOT/target/gates}"
mkdir -p "$OUT"
SUMMARY="$OUT/SUMMARY.txt"

GATES=()
for f in "$ROOT"/gates/g_*.sh; do
  [[ -e "$f" ]] || continue
  if [[ $# -gt 0 ]]; then
    keep=0
    for pat in "$@"; do
      case "$(basename "$f")" in *"$pat"*) keep=1 ;; esac
    done
    [[ "$keep" == "1" ]] || continue
  fi
  GATES+=("$f")
done

if [[ ${#GATES[@]} -eq 0 ]]; then
  echo "no gates matched: $*" >&2
  exit 2
fi

{
  echo "Glass Order gate suite"
  echo "root:       $ROOT"
  echo "xous-core:  ${GLASS_XOUS_DIR:-$(cd "$ROOT/.." && pwd)/xous-core}"
  echo "offline:    ${GLASS_OFFLINE:-0}"
  echo "started:    $(date -u '+%Y-%m-%dT%H:%M:%SZ' 2>/dev/null || echo unknown)"
  echo ""
} | tee "$SUMMARY"

pass=0; fail=0; skip=0
for f in "${GATES[@]}"; do
  name="$(basename "$f" .sh)"
  printf '=== %s ... ' "$name"
  start=$(date +%s 2>/dev/null || echo 0)
  "$f"
  ec=$?
  end=$(date +%s 2>/dev/null || echo 0)
  secs=$(( end - start ))
  case "$ec" in
    0)  printf 'PASS (%ss)\n' "$secs"; pass=$((pass+1));  verdict="PASS" ;;
    77) printf 'SKIP (%ss)\n' "$secs"; skip=$((skip+1));  verdict="SKIP" ;;
    *)  printf 'FAIL (exit %s, %ss)\n' "$ec" "$secs"; fail=$((fail+1)); verdict="FAIL exit=$ec" ;;
  esac
  printf '%-14s %-7s %ss\n' "$name" "$verdict" "$secs" >> "$SUMMARY"
done

{
  echo ""
  echo "passed: $pass  failed: $fail  skipped: $skip"
} | tee -a "$SUMMARY"

if [[ "$fail" -ne 0 ]]; then
  echo ""
  echo "Failing gate logs are in $OUT/*.log" >&2
  exit 1
fi
exit 0
