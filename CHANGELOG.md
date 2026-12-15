# Changelog

## Unreleased
- **Fix (`ordererd`, board-verified hang)**: the BIO witness FIFO poll and the SH1106 I2C flush ran
  synchronously in the request path, before the reply was sent. On physical silicon the first
  `SubmitCell` on the post-upgrade firmware never answered (the intent was already journaled and
  synced, so no data was lost, but the device stopped responding until power-cycled). Both now run on
  dedicated background threads fed by bounded channels (`sync_channel`, drop-if-full): the witness is a
  best-effort proof log, the panel flush is cosmetic, and neither can block, delay, or fault the
  request/reply loop. Frontpanel LED pushes stay on the request path (single CSR writes that were
  exercised successfully on every open/close). `BioNotaryEngine` gained an explicit `unsafe impl Send`
  justified by the `Arc<Mutex<..>>` serialization of all CSR access.
- **Fix (`firmware/bio-frontpanel`)**: the Version 3-L QR encoder wrote format-information bits onto the
  timing pattern (`6,8`) and mapped them LSB-first, so the on-OLED `58x58` `GO1C` QR could not be decoded.
  It now uses the ISO/IEC 18004 format coordinates with MSB-first bit order, supports all eight mask
  patterns, and picks the mask with the lowest ISO penalty score (`encode_v3_alnum_with_mask` added).
- **Test (`firmware/bio-frontpanel`)**: QR conformance suite against the host `qrcode` crate - the format
  table for all 8 masks, data-codeword bit packing, per-mask bitmap parity and best-mask selection, using
  real `GO1C:<epoch>:<seq>:<tx12>:<root12>` locators.
- **Feature (`crates/glassctl`)**: `POST /api/slash` (stake / beacon / reorder via the `cast` CLI, argv
  only - never a shell - with every value validated as hex or decimal, rejected in read-only mode, and
  fail-closed with `503` when `GLASS_LOG_ADDR` is unset) plus
  `GET /api/receipt/lookup?epoch=N&seq=K`, which resolves an OLED `GO1C:` locator back to the signed
  receipt and its portable `GO1.` token after re-verifying the signature.
- **Feature (`web/`)**: "Slash Bond On-Chain (Anvil)" button wired to `POST /api/slash`, enabled after the
  verifier catches `REORDERING` / `OMISSION`, stating plainly which call it will make.
- **Docs**: `docs/setup.md` section 7 documents the on-chain slashing preconditions, environment variables,
  the mandatory `Origin` + bearer auth on `POST`, and the new endpoints.
- **Fix (launcher & scripts)**: `play.sh` no longer hardcodes the checkout name (it started the emulator
  with `../glass-order/...`, so any other directory name silently degraded to browser-only mode), no longer
  exports `GLASS_ORDER_HOSTLINK_LISTEN` / `GLASS_ORDER_ALLOW_DEV_RESET` (nothing read them, so a `GLASS_ADDR`
  override waited 40 s and fell back), now exports `GLASS_ORDER_EMU_ADDR` - the variable `hostlink` actually
  reads - prints the emulator log tail on failure, and stops waiting as soon as the emulator exits.
  `scripts/demo.sh` carried the same hardcoded path in three places. Path computation now lives in one
  file, `scripts/lib-paths.sh`.
- **Feature (`play.ps1`)**: PowerShell twin of the launcher, so Windows users do not need bash.
- **Fix (xous-core patch 0002)**: `patches/0002-xous-core-xtask-app-paths.patch` stops an absolute Windows
  app path (`C:\...\hostlink.exe`) from being parsed as `name:path` - which made two apps share the name `C`
  and silently dropped the second one, so `cargo xtask dabao-emu` listened on nothing. The duplicate-name
  message now says what to check. `patches/apply-patches.sh` applies every numbered patch in order and
  reports which one does not fit.
- **Feature (`ordererd`)**: `BIO_WITNESS` logs the recovered BIO cycle stamp (`cycles=0x...`) by inverting
  the witness core's `(tx_word XOR x31) + 1` reply, and `BIO_WITNESS_TIMEOUT` when the core does not answer.
  `glass-model::witness` gained `encode_witness_reply` / `recover_cycle_stamp` with a wraparound round-trip
  test.
- **Feature (`hostlink`)**: accepts `GLASS_ORDER_HOSTLINK_LISTEN` as an alias for `GLASS_ORDER_EMU_ADDR`
  and warns when both are set and disagree, so a port override can no longer silently bind the default.
- **Feature (`gates/`, `scripts/gates.sh`, `scripts/claims-lint.sh`)**: a nine-gate suite - host tests,
  firmware + RISC-V cross-build, both independent verifiers, web/bridge static + unit tests, Foundry,
  BIO witness, OLED/QR, claims-lint, and an end-to-end hosted-emulator epoch that additionally
  regression-tests patch 0002 using absolute app paths. Gates report honest `SKIP`s and log to
  `target/gates/`.
- **Feature (`bio-frontpanel`)**: `examples/oled_preview.rs` renders all eight `ScreenPage` variants as
  ASCII art with no hardware attached.
- **Docs**: added `docs/BIO_WITNESS.md` (already cited by `glass-model`, previously missing),
  `docs/TROUBLESHOOTING.md`, `docs/bridge-api.md`, and `docs/SILICON.md` (a repo-native, hand-maintained
  silicon surface table, distinct from the earlier archive's generated one). Added `scripts/check-env.sh`
  and extended `check-env.ps1` to find Foundry in `~/.foundry/bin`, verify `cryptography`/`pytest`, and
  report whether the xous-core patches are applied.
- **Fix (docs)**: the flashing recipe no longer hardcodes `../glass-order/...`; it derives the repo path,
  so the instructions work for any checkout name.

## 0.1.0
- Initial open-source release of **Glass Order** for Dabao (Baochip-1x, RISC-V RV32IMAC / Xous).
- Fixed-offset binary protocol (`crates/glass-proto`), deterministic state machine with relative OWC anti-rollback (`crates/glass-model`), and `ChaCha20` at-rest RRAM journal wrapping (`firmware/ordererd`).
- Dual-core 700 MHz BIO co-witness & `PB4`/`PB5` front-panel driver, SH1106 `0x3C` OLED renderer with `58×58` `GO1C` QR, and live `Sv32` isolation trap probe (`firmware/hostlink`, `firmware/bio-frontpanel`).
- `GlassLog.sol` on-chain anchor and EVM `0x02` `sha256` bond slashing (`contracts/`), independent JS/Python/Rust verifiers (`verifier/`), and Live Hardware Notary + Playable Toy Web UI (`web/`).
