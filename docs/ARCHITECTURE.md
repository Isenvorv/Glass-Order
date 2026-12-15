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

## 5. Front Panel (`firmware/bio-frontpanel`, optional SH1106)
Two state models, deliberately separate:

- **Device snapshot** (owned by `ordererd`): epoch, accepted count, transcript-root prefix, counter value, fingerprint. Refreshed by every response, including `Ping`.
- **Display state** (owned by `display::PageManager`, pure `no_std`, host-tested): the page that is actually on the glass. A response can only repaint the panel when its page request *wins* arbitration.

| Page | Priority | Lease | Notes |
|---|---|---|---|
| `Ready` | 10 | — | provisioned, no open epoch |
| `FirstContact` | 15 | — | identity fingerprint |
| `EpochOpen` | 30 | — | epoch, `N/cap`, root prefix, counter |
| `Sealed` | 40 | — | 4-word close code |
| `ReceiptLocator` | 60 | 10 s | `GO1C:` locator + QR for one receipt |
| `Refused` | 70 | 3 s | device error text |
| `TrapAlert` | 100 | 3 s | verified MMU trap from the sacrificial probe |

Rules the manager enforces (each is a unit test in `display.rs`):

1. **`Ping`/`Status`/`Descriptor` never erase a receipt, a refusal, or an alarm.** Routine traffic stops at the arbitration gate; only the snapshot is updated.
2. **A lease ends by itself.** When a receipt or refusal lease expires, `tick()` re-activates the page that was on screen before (the epoch page), so the operator does not have to interact.
3. **A newer receipt replaces the one on screen** inside the previous lease, so a burst of intents still shows the last locator.
4. **Higher priority wins, leases do not hide errors:** a refusal (70) or trap alert (100) takes the screen even mid-lease; the lease only protects against routine refreshes.
5. **Operator transitions** (`OpenEpoch`, `Sealed`) use `force()`, which bypasses a receipt lease. A trap alert that arrives *after* the transition still takes the screen and hands it back when its lease expires; an alert that was already up is replaced by the operator's page — the alert is not lost, because it is also logged (`LIVE_MMU_TRAP_ALERT`) and counted in the `probe-isolation` reply.

There is no percentage during an epoch: the device does not expose progress, so the panel shows accepted count against the fixed cap and nothing else. The receipt page is drawn with `qr_v3` (29×29, 2× scale); the 64 px-tall panel cannot fit the 4-module quiet zone the QR spec asks for, and the page says `GO1C:` in text so the token is still readable if a scanner refuses the symbol.

**Nothing on the glass can wedge a request.** The page manager only *decides*; drawing happens on a dedicated flush thread fed by a bounded queue (drop-if-full), and the BIO co-witness FIFO poll runs on its own thread too. This matters: on physical silicon the pre-upgrade firmware ran both synchronously before replying, and the first `SubmitCell` on the new build never answered — the intent itself was already durable (journal → sync → release), but the device needed a power cycle to come back. Witness and panel work is now best-effort and off the reply path, so a stuck FIFO or a hung I2C transfer costs a log line or a stale frame, never the device.

