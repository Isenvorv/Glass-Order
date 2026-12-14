# Glass Order Protocol v0.2 (`GO-v2`)

> Canonical wire specification (replaces the earlier v0.1 draft). Frozen against `crates/glass-proto/`, `crates/glass-test-vectors/`, `verifier/python/glass_verify.py`, and `verifier/js/glass_verify.mjs`.

## 1. Constants & Measured Storage Quotas

```text
PROTOCOL_VERSION            = 2
SUITE_ID                    = 1        # Classical Suite 1 (see docs/suites.md; suite-agile)
MAX_INTENTS_PER_EPOCH       = 64
MAX_STORED_EPOCHS           = 8        # bounded dynamically by remaining reserved journal slots
DEFAULT_MIN_EPOCH_WINDOW_MS = 1_000
DEFAULT_MAX_EPOCH_WINDOW_MS = 3_600_000
CELL_SIZE                   = 512      # bytes (fixed-size encrypted transport cell)
PLAINTEXT_INTENT_SIZE       = 256      # bytes (fixed-size padded canonical intent)
SIGNED_BODY_LEN             = 192      # bytes (signed user body excluding 64-byte signature)
MAX_MESSAGE_SIZE            = 64       # bytes
RECEIPT_TOKEN_LEN           = 387      # 259 B Receipt + 64 B Ed25519 sig + 32 B sign_pk + 32 B enc_pk (GO1.<516 b64url chars>)
COMPACT_RECEIPT_LEN         = 323      # legacy 259 B Receipt + 64 B Ed25519 sig (~431 base64url chars)
```

On Dabao RRAM (`AppKey` slots `136..1536`, `32 B/slot`):
- Superblocks (`136..146`): two `136`-byte binary frames (`5` slots each = `160 B`).
- Journal (`146..1536`): `1,390` slots (`44,480 B`). Measured slot costs: `EpochOpened` = `15` slots, `IntentAccepted` = `16` slots (`511 B`), `SealingStarted` = `3` slots, `EpochClosed` = `15` slots (`CLOSE_RESERVE_SLOTS = 18`).
- Lifetime capacity without reset on real Dabao: **`64` intents in Epoch 1 + `~18` intents in Epoch 2 (`82` intents total)** across `1,390` RRAM slots (`4` prov + `15` open + `64×16` + `18` close = `1,061` slots in Epoch 1, leaving `329` slots for Epoch 2), and hardware OWC slot `128` cannot be reset. `remaining_intent_capacity` is exposed in signed `Status`. See [docs/setup.md](setup.md) for the board-day budget.

## 2. Bound Rules & Domain Separation Tags

```text
VALIDITY_RULE_V2 = "GO-VALIDITY-v2:suite=1;canonical=fixed256;epoch=open;action=POST_MESSAGE(1);sig=ed25519_strict;nonce=unique_in_epoch;payload<=64;zero_pad=true;dedup=tx_id_body;cap=64"
ORDERING_RULE_V2 = "GO-ORDERING-v2:suite=1;sort_by(sha256('GO-ORD-v2'||beacon||tx_id),tx_id);committed_in_open;revealed_in_close;min_window"
```

- **Device ID:** `SHA256("GO-DEVICE-v1" || signing_pubkey || encryption_pubkey || suite_id)`
- **8-word Fingerprint (`F9`):** 8 × 11 bits (`88` bits) MSB-first from `device_id[0..11]` indexed into the 2048-word BIP-39 English list.
- **Per-Epoch Encryption Key (`#12`):** `epoch_enc_sk = SHA256-HKDF(salt="GO-EPOCH-ENC-SALT-v2", ikm=enc_seed, info="GO-EPOCH-ENC-v2" || epoch.to_be_bytes())`, matching `EpochOpen.encryption_epoch_public_key`.
- **Beacon Commit / Shuffle (`D2`):** `SHA256("GO-BEACON-v2" || beacon_32)` committed in `EpochOpen` (and mirrored in challenged `Status`); revealed in `EpochClose`; final order sorted ascending by `(SHA256("GO-ORD-v2" || beacon || tx_id), tx_id)`.
- **Domain-separated Signatures:** `GO-INTENT-SIG-v1` (192 B), `GO-OPEN-v2` (299 B), `GO-RECEIPT-v2` (259 B), `GO-CLOSE-v2` (299 B), `GO-STATUS-v2` (334 B), verified with strict Ed25519 (`S < L`, canonical `y < 2^255-19`, full 8-torsion rejection).

## 3. Fixed-Offset Binary Signing Layouts

*(Note: `opened_at_ms`, `min_window_ms`, `max_window_ms`, and `closed_at_ms` use device-logical monotonic milliseconds across reboots, NOT UTC wall clock.)*

- **`EpochOpen` (299 B):** `[0] ver(1), [1] suite(1), [2..34] device_id, [34..42] epoch(u64), [42..74] prev_close_hash, [74..82] opening_counter(u64), [82] counter_mode(1=Strict,2=Epoch,3=DevSim), [83..91] opened_at_ms(u64), [91..99] min_window_ms(u64), [99..107] max_window_ms(u64), [107..139] beacon_commitment, [139..171] validity_rule_hash, [171..203] ordering_rule_hash, [203..235] build_id, [235..267] boot_report_hash, [267..299] encryption_epoch_pk`
- **`Receipt` (259 B):** `[0] ver(1), [1] suite(1), [2..34] device_id, [34..42] epoch(u64), [42..50] acceptance_sequence(u64), [50..82] tx_id, [82..114] cell_hash, [114..122] accepted_count(u64), [122..154] transcript_root, [154..162] counter_value(u64), [162] counter_mode(1), [163..195] validity_rule_hash, [195..227] ordering_rule_hash, [227..259] build_id`
- **`EpochClose` (299 B):** `[0] ver(1), [1] suite(1), [2..34] device_id, [34..42] epoch(u64), [42..74] prev_close_hash, [74..82] opening_counter(u64), [82..90] closing_counter(u64), [90] counter_mode(1), [91..99] closed_at_ms(u64), [99..131] beacon(32), [131..139] accepted_count(u64), [139..171] final_transcript_root, [171..203] ordered_list_hash, [203..235] validity_rule_hash, [235..267] ordering_rule_hash, [267..299] build_id`
- **`Status` (334 B):** `[0] ver(1), [1] suite(1), [2..34] challenge_nonce, [34..66] device_id, [66..74] epoch(u64), [74] state(1), [75] rollback_detected(1), [76] provisioned(1), [77..85] next_seq(u64), [85..93] accepted_count(u64), [93..125] transcript_root, [125..157] prev_close_hash, [157..165] counter_value(u64), [165] counter_mode(1), [166..198] beacon_commitment, [198..206] remaining_intent_capacity(u64), [206..238] validity_rule_hash, [238..270] ordering_rule_hash, [270..302] build_id, [302..334] boot_report_hash`

## 4. Allowed Operations, Retries & Boundaries

- Host operations: `PING`, `PROVISION`, `GET_DESCRIPTOR`, `OPEN_EPOCH`, `SUBMIT_CELL`, `GET_RECEIPT`, `CLOSE_EPOCH`, `EXPORT_EPOCH`, `CHALLENGE_STATUS`, and dev-only `DEV_ARCHIVE_RESET`. No `sign_arbitrary_digest` exists.
- `SUBMIT_CELL` checks `decrypt -> verify_sig -> tx_id -> dedup` **before** capacity/window/closed checks, so retrying a cell returns its original signed receipt even at `EpochFull` or after `Closed`. `GET_RECEIPT(tx_id)` provides read-only receipt retrieval.
- Malformed/forged/invalid cells return uniform opaque `"cell rejected"`.
- **Known limits:** The device cannot observe pre-delivery host packet drops, host delivery delays prior to receipt, or which epochs the operator chooses to open.
