# Glass Order Architecture (`docs/ARCHITECTURE.md`)

## 1. Two-Process Sv32 Isolation (`xous-core` on Bao1x Dabao)
- **`ordererd` (PID 8):** Holds the Ed25519 signing key (`static_sk`), X25519 epoch decryption key (`static_ek`), RRAM keystore access (`slots 132..1535`), and OWC slot `128`. Never speaks directly to USB.
- **`hostlink` (PID 9):** Unprivileged USB HID (`1d50:6197`) parser and IPC forwarder. Cannot map `ordererd` RAM (`Sv32 LoadPageFault`), cannot access keystore slots `132..1535`, and is denied `BioOp` calls by `H1` (`bio_caller_allowed`).

## 2. Critical Write-Order Invariant: `sign -> journal -> sync -> release`
Every state-mutating operation (`Provision`, `OpenEpoch`, `SubmitCell`, `CloseEpoch`) follows a strict ordering so a USB power cut never leaves a released signature without durable state:
1. **Validate & Compute:** Verify epoch state, sequence/slot budget, and compute the receipt/close payload and Ed25519 signature in RAM.
2. **Journal Append:** Append the hash-chained `GORC` record to RRAM (`slots 146..1535`).
3. **Sync (`Superblock` / OWC):** Update the alternating `Superblock` (`slots 136..145`, CRC32-protected) and (on close) increment OWC slot `128`. If `Superblock` write fails (`sync()` error), in-memory state is not committed ahead of flash (`rram_storage.rs`).
4. **Release:** Only after durable sync succeeds is the `Signed<Receipt>` or `Signed<EpochClose>` returned over IPC to `hostlink` and USB HID.

## 3. RRAM Storage Layout
- `132..134`: Device identity & key seeds (`static_sk`, `static_ek`).
- `135`: Canary slot (isolation probe target).
- `136..145`: Alternating `Superblock` A/B slots.
- `146..1535`: `1,390` `GORC` journal slots (`64` intents in Epoch 1 + `~18` in Epoch 2).
- `OWC 128`: Monotonic hardware epoch counter (never resets in `Epoch` mode).

## 4. Host & Verifier Plane
- `crates/glass-proto`: `no_std` wire types, fixed encoders/decoders, `GO1.` receipt tokens.
- `crates/glass-model`: Pure-Rust state machine (`Orderer<S, V, C, E>`) shared between host tests and `ordererd`.
- `crates/glassctl`: Host CLI + hardened `127.0.0.1` HTTP bridge (`web/`).
- `verifier/python` & `verifier/js`: Independent offline and RPC verifiers.
