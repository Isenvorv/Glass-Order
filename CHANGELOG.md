# Changelog

## 0.1.0
- Initial open-source release of **Glass Order** for Dabao (Baochip-1x, RISC-V RV32IMAC / Xous).
- Fixed-offset binary protocol (`crates/glass-proto`), deterministic state machine with relative OWC anti-rollback (`crates/glass-model`), and `ChaCha20` at-rest RRAM journal wrapping (`firmware/ordererd`).
- Dual-core 700 MHz BIO co-witness & `PB4`/`PB5` front-panel driver, SH1106 `0x3C` OLED renderer with `58×58` `GO1C` QR, and live `Sv32` isolation trap probe (`firmware/hostlink`, `firmware/bio-frontpanel`).
- `GlassLog.sol` on-chain anchor and EVM `0x02` `sha256` bond slashing (`contracts/`), independent JS/Python/Rust verifiers (`verifier/`), and Live Hardware Notary + Playable Toy Web UI (`web/`).
