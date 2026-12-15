# BIO Witness (`WITNESS-TALLY`) — `docs/BIO_WITNESS.md`

The co-notary: a **second, independent core** recounts what the CPU says it accepted, so a
compromised `ordererd` cannot quietly inflate or rewrite its own tally. The CPU is the
thing being checked, which is why the check runs somewhere else.

Implemented in two places that are tested against each other:

| Piece | Where | Role |
| --- | --- | --- |
| Device program | `firmware/ordererd/src/main.rs` (`bio_witness_code`, `bao1x_api::bio_code!`) | runs on a BIO core, owns the tally in its own registers |
| Host oracle + simulator | `crates/glass-model/src/witness.rs` | `WitnessTallyRef` (reference) and `BioWitnessSim` (FIFO protocol) |

The front panel (`firmware/bio-frontpanel`, BIO `Fifo0` → `PB4`/`PB5`) is a *different* core with
a *different* job: it strobes the heartbeat/accept pins. It is not part of the tally.

## 1. Resources claimed

| Core | FIFOs | Pins | Purpose |
| --- | --- | --- | --- |
| Core 0 (`ordererd-witness`) | `Fifo1` (in, `SFR_TXF1`), `Fifo2` (out, `SFR_RXF2`) | none | tally + cycle stamp |
| Core 1 (`ordererd-panel`) | `Fifo0` (in) | `PB4` heartbeat, `PB5` accept | front-panel strobe |

Claimed through `BioResources::claim_resources` with `CoreRequirement::Any`; if a claim or
`init_core` fails, `ordererd` logs and continues **without** the witness rather than failing the
epoch. Grant handles are held for the lifetime of the process (`_witness_grant`, `_panel_grant`).

## 2. Device program (Core 0)

```asm
10:
  mv  x10, x17        # x17 = FIFO1 receive word
  mv  x11, x31        # x31 = free-running BIO cycle counter
  xor x10, x10, x11   # mix the cycle stamp into the payload
  addi x10, x10, 1    # guarantees a non-zero reply even if word == stamp
  mv  x18, x10        # x18 = FIFO2 transmit word
  j   10b
```

So every reply is `(tx_word XOR cycle_stamp) + 1`. The mixing is why a replayed or stale FIFO word
cannot look like a fresh reply, and the `+1` keeps the reply distinguishable from an empty FIFO.

The stamp is **exactly recoverable on the host** because the host knows the word it sent:

```rust
// crates/glass-model/src/witness.rs
pub const fn encode_witness_reply(tx_word: u32, cycle_stamp: u32) -> u32 {
    (tx_word ^ cycle_stamp).wrapping_add(1)
}
pub const fn recover_cycle_stamp(reply: u32, tx_word: u32) -> u32 {
    reply.wrapping_sub(1) ^ tx_word
}
```

`ordererd` logs both halves on every accepted intent:

```text
BIO_WITNESS epoch=1 seq=1 tag=0x8c10a7d8 cycles=0x0001f3a9
```

`tag` is the value the core returned; `cycles` is the recovered `x31` stamp at the moment the core
latched the word — a device-side latency witness that costs **no wire-format change**. If the FIFO
never answers within the bounded spin (200,000 polls) `ordererd` logs
`BIO_WITNESS_TIMEOUT epoch=… seq=…` and the epoch continues: a missing witness is visible, not fatal.

> Historical note: the implementation plan described this field as `(bio_tag, x20_cycles)` and as an
> `x17`→`x18` FIFO pair. What ships is `(tag, cycles)` recovered from `x31`, on `Fifo1`/`Fifo2`.
> `x20` is the front-panel program's halt quantum, not a cycle counter, so a literal `x20_cycles`
> never existed.

## 3. FIFO word protocol (host ↔ Core 0)

Commands are ASCII-tagged words; replies start with `OK` or `DENY`.

| Word | Value | Meaning |
| --- | --- | --- |
| `BIO_CMD_OPEN` | `0x5754_0001` | start an epoch |
| `BIO_CMD_ACCEPT` | `0x5754_0002` | record one accepted intent |
| `BIO_CMD_QUERY` | `0x5754_0003` | read the tally |
| `BIO_CMD_RESYNC` | `0x5754_0004` | rebuild the tally from durable records |
| `BIO_REPLY_OK` | `0x4F4B_0001` | accepted |
| `BIO_REPLY_DENY` | `0x444E_5900` | refused |

**OPEN** — `[OPEN, epoch_hi, epoch_lo]` → `[OK]`; resets `r_next_seq = 1`, `r_count = 0`,
`r_rolling_crc = 0`.

**ACCEPT** — `[ACCEPT, epoch_hi, epoch_lo, seq_hi, seq_lo, count_hi, count_lo, tx_id(8 words LE),
body_crc32, body_len, body words (LE, zero padded)]` → `[OK]` or `[DENY]`.

The core denies unless **all** of these hold, which is the point:

1. `epoch` equals the epoch it was opened with,
2. `seq == r_next_seq` — no gaps, no replay, no reordering,
3. `count == seq` — the CPU's own count agrees with the position,
4. `crc32_ieee(0, body) == body_crc` — the receipt body the CPU is about to sign is the body the
   core was shown.

On success: `r_next_seq += 1`, `r_count += 1`, `r_rolling_crc = crc32(r_rolling_crc, tx_id)`.

**QUERY** — `[QUERY, epoch_hi, epoch_lo]` → `[OK, count_hi, count_lo, rolling_crc]`, or
`[DENY, 0, 0, 0]` if the epoch does not match.

**RESYNC** — `[RESYNC, epoch_hi, epoch_lo, n, tx_id(8 words LE) × n]` → `[OK]`. Used after a
rollback or recovery so the core can be brought back in line with the durable journal **only** from
records the device can still prove.

`crc32_ieee` is the standard IEEE 802.3 polynomial (`0xEDB8_8320`), computed bitwise and table-free
so the same function fits a 4 KiB BIO window.

## 4. What is actually tested

```bash
cargo test -p glass-model --release witness
cargo test -p glass-model --release c3_two_oracles_1m_random_receipts_agree
```

* `c3_two_oracles_1m_random_receipts_agree` — a differential test: `BioWitnessSim` and
  `WitnessTallyRef` are fed **1,000,000** pseudo-random receipts (`10,000` in debug) and the running
  `(count, rolling_crc)` must agree at every 10,000-step checkpoint.
* `witness_reply_cycle_stamp_round_trips` — pins `encode`/`recover` together, including the
  `0xFFFF_FFFF` wraparound cases, so the host decode cannot silently drift from the device program.

Coverage, not percentages: **the protocol state machine and the cycle-stamp algebra are
`HOST-TESTED`; the BIO core itself has never been flashed** (see `docs/VERIFICATION-STATUS.md`,
"BIO cores running application logic on silicon" — `0 of 4` demonstrated).

## 5. What this does and does not prove

**Does:** the tally the device reports at close is recomputed by an independent core from the same
receipt bodies, so an `ordererd` that skips, reorders or double-counts an intent disagrees with the
co-notary and cannot produce a matching close. A missing or wedged witness core is detectable
(`BIO_WITNESS_TIMEOUT`), and a witness that answers with a value inconsistent with the submitted
word is ruled out by strict equality, not by plausibility.

**Does not:** prove the BIO core runs the program it was given. There is no measurement of the BIO
instruction memory, so the argument assumes the loader loaded `bio_witness_code` — that is a
`SOURCE-READ` property of `bao1x-hal-service`, not a hardware attestation. It also does not prove
the *inputs* were honest: a malicious host can always withhold an intent before acceptance
(no receipt, no witness) — that case is covered by the receipt's absence, not by the tally.
