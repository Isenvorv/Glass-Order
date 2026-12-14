# State Machine & Invariants

## 1. Epoch States

- `Uninitialized` — Blank vault on boot; awaits explicit `Provision` command (`JournalRecord::DeviceProvisioned`).
- `Idle` — Provisioned identity loaded; permits `OPEN_EPOCH`.
- `Open` — Accepting `SUBMIT_CELL` up to `MAX_INTENTS_PER_EPOCH` (`64`) while reserving `CLOSE_RESERVE_SLOTS`.
- `Sealing` — Entered on `CLOSE_EPOCH` (refused if `elapsed_ms < min_window_ms`); rejects new cells, sorts accepted txs by `SHA256("GO-ORD-v2" || beacon || tx_id)`, reveals `beacon`, and persists `EpochClose`.
- `Closed` — Epoch finalized; permits `EXPORT_EPOCH` and `OPEN_EPOCH` (`epoch + 1`).
- `Full` — Quota full (`MAX_STORED_EPOCHS` or remaining slots < close reserve); refuses new intents/epochs without overwriting evidence.
- `SafeReadOnly` — Entered on mid-journal corruption or counter/epoch rollback mismatch (`rollback_detected = true`). Exports existing evidence only.

## 2. Recovery State Machine

1. Read both superblocks (`SB0`, `SB1`); pick highest valid checksummed `generation`.
2. Scan hash-chained journal; if `valid_count < journal_head_count` or `hash_at(journal_head_count) != Some(last_record_hash)`, enter `SafeReadOnly` (`ROLLBACK`). Valid unanchored records ahead of `journal_head_count` (from a torn write between journal sync and superblock write) are preserved and state is recovered from the journal tail.
3. Verify hardware counter consistency (`Epoch`: `hw == first_open_opening_counter + closed_epochs`, or `{+0, +1}` in `Sealing`; `Strict`: `anchor <= hw <= anchor + 1`). Mismatch -> `SafeReadOnly` (`ROLLBACK`).
4. Replay committed records (`OPEN` -> resume, `SEALING` -> `finish_close()`, `CLOSED` -> permit export or next epoch).
