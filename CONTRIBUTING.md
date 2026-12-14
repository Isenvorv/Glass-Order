# Contributing

1. Run `cargo fmt --check`, `cargo test --workspace --release`, `cargo test --release --manifest-path firmware/Cargo.toml --workspace`, `node --test verifier/js/test_verify.mjs web/test_web.mjs`, `python -m pytest -v verifier/python`, and `forge test --root contracts`.
2. Do not commit binary `.uf2` images or local `.glassctl/` state.
3. Keep line endings LF (`eol=lf` in `.gitattributes` / `.editorconfig`).
