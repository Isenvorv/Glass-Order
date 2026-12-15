#!/usr/bin/env python3
"""Map a panic breadcrumb back to a source file.

The ordererd panic hook records `(fnv12(file) << 12) | line` in the flight
recorder (see firmware/ordererd/src/diag.rs). This script hashes every Rust
source file in the repo the same way and prints the matches, so a diag ring
entry like `a:00d4a1` can be read as `PANIC src/foo.rs:1234`.

Usage: python scripts/diag-symbols.py <hash-hex>   (e.g. 0x0d4)
"""
import pathlib
import sys


def fnv12(text: str) -> int:
    h = 0x811C9DC5
    for b in text.encode():
        h ^= b
        h = (h * 0x01000193) & 0xFFFFFFFF
    return (h >> 20) & 0xFFF


def main() -> int:
    if len(sys.argv) != 2:
        print(__doc__, file=sys.stderr)
        return 2
    want = int(sys.argv[1], 16) & 0xFFF
    root = pathlib.Path(__file__).resolve().parent.parent
    hits = 0
    for path in root.rglob("*.rs"):
        if "target" in path.parts:
            continue
        rel = path.relative_to(root).as_posix()
        # The firmware sees the path as source gave it (relative to its crate),
        # so also try the suffix after the crate directory.
        candidates = {rel}
        for marker in ("firmware/", "crates/"):
            if marker in rel:
                candidates.add(rel.split(marker, 1)[1])
        for c in candidates:
            if fnv12(c) == want:
                print(f"0x{want:03x} -> {rel}")
                hits += 1
    if not hits:
        print(f"0x{want:03x} matches no source file (stale build?)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
