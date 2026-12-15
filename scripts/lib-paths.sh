#!/usr/bin/env bash
# shellcheck shell=bash
#
# Shared path helpers for the Glass Order scripts.
#
# Source it, do not execute it:  . "$ROOT/scripts/lib-paths.sh"
#
# Why this file exists: the emulator receives its app binaries as *arguments to
# `cargo xtask dabao-emu`*, which runs with the xous-core checkout as its working
# directory. Every script that started an emulator used to hardcode
# `../glass-order/firmware/target/release/...`, so the moment the checkout had a
# different name (a fork, a CI workspace, `crossbar/`) the emulator silently
# started without its apps. One helper, one place to get it right.

# `.exe` on Windows hosts (Git Bash / MSYS / Cygwin / plain Windows), empty elsewhere.
glass_ext() {
  case "$(uname -s 2>/dev/null || echo unknown)" in
    MINGW*|MSYS*|CYGWIN*) printf '.exe'; return ;;
  esac
  if [[ "${OS:-}" == "Windows_NT" ]]; then printf '.exe'; fi
}

# glass_app_path <repo_root> <xous_dir> <binary-basename>
#
# Prints the path to pass to `cargo xtask dabao-emu`:
#   * a path relative to <xous_dir> when the two checkouts are siblings - this is
#     the shape that always works, whatever the checkout is called;
#   * otherwise an absolute path, converted for native Windows consumers.
glass_app_path() {
  local root="$1" xous="$2" name="$3" ext p rp xp
  ext="$(glass_ext)"
  # Normalise whatever form we were handed (POSIX, or a Windows-style path) into a
  # POSIX absolute path, so the sibling comparison below cannot fail on syntax.
  rp="$(cd "$root" 2>/dev/null && pwd -P)" || rp="$root"
  xp="$(cd "$xous" 2>/dev/null && pwd -P)" || xp="$xous"
  if [[ "$(dirname "$rp")" == "$(dirname "$xp")" ]]; then
    printf '../%s/firmware/target/release/%s%s' "$(basename "$rp")" "$name" "$ext"
    return 0
  fi
  p="$rp/firmware/target/release/$name$ext"
  if command -v cygpath >/dev/null 2>&1; then
    p="$(cygpath -m "$p")"
  fi
  printf '%s' "$p"
}

# glass_xous_dir <repo_root>  ->  the sibling xous-core checkout (GLASS_XOUS_DIR wins)
glass_xous_dir() {
  local root="$1"
  printf '%s' "${GLASS_XOUS_DIR:-$(cd "$root/.." && pwd)/xous-core}"
}

# glass_free_port_check <host:port>  ->  0 if nothing is listening there
glass_port_free() {
  local addr="$1" h="${1%%:*}" p="${1##*:}"
  if command -v ss >/dev/null 2>&1; then
    ! ss -ltn 2>/dev/null | grep -q "[:.]$p[[:space:]]"
  elif [[ -e /dev/tcp ]]; then
    ! (echo > "/dev/tcp/$h/$p") 2>/dev/null
  else
    return 0
  fi
}
