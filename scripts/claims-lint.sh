#!/usr/bin/env bash
set -euo pipefail
#
# claims-lint - reject marketing overclaims that this project cannot support.
#
# The rule this enforces: every claim in the documentation must be backed by an
# observation, and where it is not, the honest label (NOT-RUN, UNKNOWN,
# SOURCE-READ, self-reported) must appear next to it instead of a stronger word.
#
# Usage:
#   scripts/claims-lint.sh              # scan the repository's markdown
#   scripts/claims-lint.sh FILE...      # scan specific files
#   scripts/claims-lint.sh --selftest   # negative control + repository scan
#
# A line containing `claims-lint:allow` is skipped, and lines that negate the
# claim ("not hardware-attested", "never panics in testing") are skipped too, so
# honest statements of a limitation are never flagged.
#
ROOT="$(cd "$(dirname "$0")/.." && pwd)"

SELFTEST=0
FILES=()
for arg in "$@"; do
  case "$arg" in
    --selftest) SELFTEST=1 ;;
    -h|--help) sed -n '2,20p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) FILES+=("$arg") ;;
  esac
done

# pattern::why it is rejected   (`::` is the separator because the patterns
# themselves contain `|` alternations)
FORBIDDEN=(
  'panic[ -]free::no operating system is panic-free; say what was actually observed'
  'never panics::an absence of panics cannot be proven by testing'
  'unhackable::security is a threat-model statement, not an absolute'
  'unbreakable::security is a threat-model statement, not an absolute'
  'untamperable::tamper-EVIDENT is the property this design actually has'
  'tamper[ -]proof::tamper-EVIDENT is the property this design actually has'
  '100% ?secure::cannot be measured; not a claim this project can support'
  'bank[ -]grade::marketing term with no testable meaning'
  'military[ -]grade::marketing term with no testable meaning'
  'perfectly secure::cannot be measured; not a claim this project can support'
  'fully secure::cannot be measured; not a claim this project can support'
  'formally[ -]verif::no machine-checked proof of this codebase exists'
  'provably secure::no proof exists in this repository'
  'provable security::no proof exists in this repository'
  'guaranteed (inclusion|security|privacy|immutability|finality)::this design explicitly does not guarantee inclusion'
  'audited by::no third-party audit of this code has been performed'
  'hardware[ -]attested::the boot report is self-reported, not hardware-attested'
  'cannot be censored::the design makes censorship visible, it does not prevent it'
  'impossible to (censor|tamper|forge|delete)::overclaim; see THREAT_MODEL.md for the limits'
)

# Words that turn an overclaim into an honest statement of a limitation.
NEGATION="(not|never|no|cannot|can't|isn't|without|rather than|unproven|unmeasured|self-reported|doesn't|does not|absent|unknown|not-run|not used|rejected|refused)"

fail=0
scan_file() {
  local f="$1" entry pat why hit n content
  [[ -f "$f" ]] || { echo "claims-lint: no such file: $f" >&2; return 1; }
  for entry in "${FORBIDDEN[@]}"; do
    pat="${entry%%::*}"
    why="${entry#*::}"
    while IFS= read -r hit; do
      [[ -n "$hit" ]] || continue
      n="${hit%%:*}"
      content="${hit#*:}"
      case "$content" in *'claims-lint:allow'*) continue ;; esac
      printf '%s' "$content" | grep -qiE "$NEGATION" && continue
      echo "FAIL $f:$n: overclaim '$(printf '%s' "$content" | sed 's/^[[:space:]]*//' | cut -c1-120)'"
      echo "     -> $why"
      fail=1
    done < <(grep -inE -- "$pat" "$f" 2>/dev/null || true)
  done
}

echo "=== claims-lint ==="

if [[ "$SELFTEST" == "1" ]]; then
  TMP="$(mktemp -d)"
  trap 'rm -rf "$TMP"' EXIT
  printf 'This device is panic-free and tamper-proof.\n' > "$TMP/bad.md"
  set +e
  bash "$0" "$TMP/bad.md" >"$TMP/bad.out" 2>&1
  ec=$?
  set -e
  if [[ "$ec" -eq 0 ]]; then
    echo "FAIL (negative control): seeded overclaim was accepted"
    cat "$TMP/bad.out"
    exit 1
  fi
  echo "PASS (negative control): seeded overclaim rejected ($(grep -c '^FAIL' "$TMP/bad.out") finding(s))"
  printf 'This device is not panic-free; the honest label is NOT-RUN.\n' > "$TMP/good.md"
  bash "$0" "$TMP/good.md" >/dev/null 2>&1 || {
    echo "FAIL (positive control): negation was flagged as an overclaim"
    exit 1
  }
  echo "PASS (positive control): negated statement accepted"
fi

if [[ ${#FILES[@]} -eq 0 ]]; then
  # Tracked and untracked markdown, minus the archive and build output.
  while IFS= read -r f; do
    case "$f" in _recovery/*|target/*) continue ;; esac
    FILES+=("$ROOT/$f")
  done < <(cd "$ROOT" && { git ls-files '*.md'; git ls-files -o --exclude-standard '*.md'; } | sort -u)
fi

for f in "${FILES[@]}"; do
  scan_file "$f"
done

if [[ "$fail" -ne 0 ]]; then
  echo ""
  echo "claims-lint FAILED. Either back the claim with an observation, or label it"
  echo "honestly (NOT-RUN / UNKNOWN / SOURCE-READ / self-reported) and, if the"
  echo "sentence is a deliberate statement of a limitation, mark the line"
  echo "'claims-lint:allow'."
  exit 1
fi
echo "PASS: no unsupported overclaims found in ${#FILES[@]} file(s)"
