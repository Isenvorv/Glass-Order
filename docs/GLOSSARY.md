# Glass Order Glossary (`docs/GLOSSARY.md`)

- **Orderer (`ordererd`, PID 8):** The isolated notary process on the chip. *Analogy:* A locked-room notary clerk who stamps receipts and writes them in a bound ledger before sliding a copy under the door.
- **Hostlink (`hostlink`, PID 9):** The untrusted USB messenger process. *Analogy:* The courier outside the locked door who hands envelopes in and carries stamps out, with no key to the safe.
- **Epoch:** A single bounded batch of encrypted intents (`OpenEpoch` -> `SubmitCell` × N -> `CloseEpoch`). *Analogy:* One sealed ballot box session.
- **Beacon:** Randomness committed at `OpenEpoch` used to sort `tx_id`s deterministically at `CloseEpoch`. *Analogy:* Drawing the deck-shuffle seed after all envelopes are already in the box.
- **Receipt (`GO1.`):** A 387-byte signed promise that an intent was accepted into an epoch. *Analogy:* A numbered claim ticket that proves the notary took your envelope; if your ticket is missing from the final list, equivocation/omission is visible.
- **One-Way Counter (`OWC 128`):** Hardware fuse/counter that can only increment. *Analogy:* A mechanical car odometer that cannot be rolled back; restoring an old disk snapshot triggers `SafeReadOnly`.
- **Superblock (`slots 136..145`):** Alternating A/B checkpoint headers in RRAM. *Analogy:* Two-page carbon-copy ledger header so a power cut mid-write leaves the previous valid page intact.
- **BIO (`WITNESS-TALLY`):** Bao1x programmable RISC-V I/O coprocessor running an independent sequence/CRC tally (`bio-witness` feature). *Analogy:* A second clerk keeping a tally clicker and checksum beside the main clerk; catches RAM corruption between accept and close, but cannot stop a compromised main clerk.
- **`SafeReadOnly`:** Fail-closed mode entered on rollback or boot-time storage corruption; refuses new epochs/receipts while remaining responsive to `status`/`export`.
- **Posture (`PostureV1`):** A self-reported snapshot of the chip's lock and anti-rollback state included with epoch metadata, explicitly distinct from hardware-rooted attestation because a custodian who reflashes firmware can alter or omit what it reports.
- **Smoke Runner:** A separate diagnostic application image that exercises chip peripherals and deterministic parity in isolation without holding custody keys or counters.
- **Rollback Lockout:** Permanent refusal of new epochs (`SafeReadOnly`) triggered when persistent storage trails the hardware monotonic counter — distinguishing storage-snapshot rewind across reflashes from ordinary power-loss recovery.
