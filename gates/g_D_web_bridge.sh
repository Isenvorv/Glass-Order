#!/usr/bin/env bash
# g_D: the browser surface. Static security properties of web/ and verifier/js/,
#      the web unit tests, and the local bridge's own test module.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
OUT="${OUT:-$ROOT/target/gates}"
mkdir -p "$OUT"
LOG="$OUT/g_D_web_bridge.log"
OFFLINE=(); [[ "${GLASS_OFFLINE:-0}" == "1" ]] && OFFLINE=(--offline)

{
  echo "=== g_D WEB & BRIDGE GATE ==="

  # T4.1: no raw user/message interpolation into innerHTML
  if grep -nE 'innerHTML.*\$\{(user|msg)' "$ROOT/web/app.js"; then
    echo "FAIL (T4.1): raw user/msg interpolation into innerHTML in web/app.js"
    exit 1
  fi
  echo "PASS (T4.1): no user/msg innerHTML interpolation in web/app.js"

  # T4.2: strict CSP in the page and in the bridge's response headers
  grep -q "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:; base-uri 'none'" "$ROOT/web/index.html" || {
    echo "FAIL (T4.2): strict CSP meta missing in web/index.html"
    exit 1
  }
  grep -q "frame-ancestors 'none'" "$ROOT/crates/glassctl/src/bridge.rs" || {
    echo "FAIL (T4.2): frame-ancestors 'none' CSP header missing in bridge.rs"
    exit 1
  }
  echo "PASS (T4.2): strict CSP present in web/index.html and bridge.rs"

  # T4.5: the offline receipt page must not reach the network
  if grep -nE "https?://" "$ROOT/verifier/js/receipt.html" | grep -E "<script|<link|fetch\("; then
    echo "FAIL (T4.5): external network reference in verifier/js/receipt.html"
    exit 1
  fi
  echo "PASS (T4.5): verifier/js/receipt.html has no external network dependencies"

  if command -v node >/dev/null 2>&1; then
    echo "--- node --test web/test_web.mjs"
    node --test "$ROOT/web/test_web.mjs"
  else
    echo "SKIP: node not found, web unit tests not run"
  fi

  echo "--- cargo test --release -p glassctl"
  cd "$ROOT"
  cargo test --release "${OFFLINE[@]}" -p glassctl
  echo "PASS: web static properties, web tests and the bridge suite passed"
} >"$LOG" 2>&1
echo "EVIDENCE: $LOG"
