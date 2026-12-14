# Journal Format & Counter Modes

## 1. `Storage` Trait

All state-machine logic runs against `crates/glass-model/src/traits.rs`:
- `MemoryStorage` — Unit & bounded-capacity tests.
- `FileStorage` — Hash-chained file journal + persistent `FileCounter` for crash/rollback harness.
- `RramSlotStorage` — Dabao `AppKeyOp` slots (`136..1536`, guarded by caller PID 8 in `keystore`).

## 2. Dual Superblocks & Hash-Chained Records

- Alternating binary superblocks (`SB0`: slots `136..141`, `SB1`: slots `141..146`, `136` bytes sealed by `SHA256("GO-SB-v2" || body)`) commit `generation`, `epoch`, `state`, `rollback_detected`, `counter_anchor`, `counter_mode`, `journal_head_count`, `last_record_hash`, and `previous_close_hash`.
- Records are hash-chained: `rec_hash = SHA256("GO-JREC-v2" || prev_record_hash || payload)`.
  - `DeviceProvisioned` (`4` slots)
  - `EpochOpened` (`15` slots, stores committed secret `beacon` before releasing `EpochOpen`)
  - `IntentAccepted` (`16` slots = `511` B)
  - `SealingStarted` (`3` slots)
  - `EpochClosed` (`15` slots)
- Before admitting any intent, `CLOSE_RESERVE_SLOTS = 18` (`3 + 15`) are reserved so closing cannot be stranded mid-epoch.
- On recovery, if `scan.valid_count < latest.journal_head_count` or `scan.hash_at(latest.journal_head_count) != Some(latest.last_record_hash)` (loss/corruption before the anchored superblock head), the device enters `SafeReadOnly` with `rollback_detected = true` rather than truncating history. Extra valid records ahead of `journal_head_count` (crash before superblock flush) are preserved and replayed.

## 3. Counter Modes

- **`Epoch` (hardware default):** Increments hardware OWC `128` once per epoch close. On reboot, anchors `base` to the first recorded `EpochOpened.opening_counter_value` and requires `hw_counter == base + closed_epochs` (or `{base + closed_epochs, base + closed_epochs + 1}` during `Sealing`); any mismatch triggers `SafeReadOnly` (`ROLLBACK`).
- **`Strict`:** Increments OWC per accepted intent.
- **`DevelopmentSimulated`:** Separate host file counter (`TEST ONLY`). Only mode where `dev-reset` is allowed.
