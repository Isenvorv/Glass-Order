# Threat Model

## 0 · Trust boundaries at a glance

**What the device proves** (to anyone holding its receipts and closes):
- An intent was accepted in a specific epoch at a specific sequence position, exactly once (gapless `1..N`, dedup by `tx_id`).
- Each receipt is signed by the device key and commits to the rolling `transcript_root`, so the accepted set cannot be silently rewritten afterwards.
- The signed `EpochClose` commits to the beacon-sorted ordered list, so omission, injection and reordering are detectable by anyone with the close.
- Boot-time anti-rollback: journal state is checked against the hardware one-way counter; a mismatch fails closed into `SafeReadOnly`.

**What the device does not prove:**
- Inclusion in execution: a packet dropped before USB gets no receipt (censorship is visible, not preventable).
- Operator identity: v0.2 has no operator authentication - anyone on USB can open/close empty epochs.
- Hardware attestation: `build_id` and `boot_report_hash` are self-reported firmware fields, not a measurement.
- Beacon freshness against a malicious device: the beacon is generated on-device, committed in open, revealed in close.

**What the host can still manipulate:**
- Delivery: drop, delay, duplicate, replay (including a stale `EpochOpen`), or withhold `EpochClose`.
- Availability: stall HID framing, refuse to publish, power the board off, or run a malicious bridge/UI.
- It cannot read intent plaintext before acceptance, read keystore slots `132..1535`, alter accepted journal records, or forge receipts/opens/closes (keystore ACLs + Sv32 isolation + Ed25519 signatures).

**What the smart contract (`GlassLog.sol`) can enforce:**
- Only an enrolled device can anchor, each epoch anchors at most once, a bond must be staked, and a fraudulent beacon or reorder proof is slashable.
- It cannot force inclusion or execution, validate arbitrary EVM state, or see intent contents - it only sees the commitments the device anchored.

## 1. Assets
- Device signing seed/key (`sk_s`) and HKDF epoch encryption seed (`sk_e`) in keystore slots `132..134`.
- Epoch secret `beacon` committed in `EpochOpen` and held until `EpochClose`.
- Accepted intent plaintexts (`intent_bytes`, `ChaCha20`-wrapped at rest under `KIND_INTENT_ACCEPTED_ENC = 6` in keystore RRAM slots `146..1535`, shielded from `PID 9` by keystore ACLs).
- Gapless sequence assignment (`1..N`) and rolling `transcript_root`.
- Durable dual `Superblock` (`136..145`) + authenticated hash-chained `GORC` RRAM journal.
- Monotonic OWC anchor (`opening_counter_value` / `closing_counter_value`, slot `128`).
- Rule & build identity (`validity_rule_hash`, `ordering_rule_hash`, self-reported `build_id`).

## 2. Adversaries
- **Malicious host / sequencer operator:** Controls USB transport; can drop, delay, duplicate, replay (including stale `EpochOpen`), tamper with ciphertext, omit accepted txs from execution, inject unaccepted txs, reorder execution, withhold `EpochClose` (visible as `PREV_CLOSE_MISSING (unattributable)` on next epoch open), submit forged/replayed `GlassLog.sol` spam events, or attempt RRAM/state rollback.
- **Physical board custodian / developer-mode flasher:** Protects against an untrusted host over USB HID and untrusted Xous apps (`PID > 8`), **NOT a custodian with physical permission to flash** `DEVELOPER MODE` UF2 images (`boot1`). Anyone who can flash custom firmware can read slots `132..1535`, forge `build_id`, or bypass software checks. Production requires hardware signed boot outside operator custody.
- **Display / SH1106 OLED channel:** The OLED is **out-of-band against a malicious host PC**. Against a **compromised `hostlink`** (`PID 9`): `_bao1x-i2c_`, IFRAM/MMIO, IOX `PB11`/`PB12`, and `_BIO server_` `InitCore`/`ClaimResources` are PID-gated to `PID <= 8`.
- **Browser origin / local bridge abuse:** Cross-origin web requests to `glassctl serve` are blocked by `127.0.0.1` loopback bind, strict `Host` & `Origin` checks (`Origin: null` rejected), zero wildcard CORS, constant-time `Authorization: Bearer <token>` on `POST` routes (`Cookie` and `?token=` rejected on `POST`), and `--read-only` mode.
- **Malicious submitter:** Sends malformed cells, small-order X25519 keys (`was_contributory()` rejection), bad Ed25519 signatures, replayed nonces, or oversized payloads. Returns uniform `"cell rejected"` and zero panics across 1M mutated requests.
- **Compromised `hostlink` process (`PID 9 > GLASS_ORDERER_PID = 8`):** Blocked by keystore ACLs, I²C/IOX/BIO ACLs, and Sv32 MMU isolation (`LoadPageFault` on raw `ordererd` RAM access).
- **Power/fault events:** Unexpected USB unplugging mid-acceptance (crash-safe dual-superblock journal recovery) or reboot-loop attempts to extend `max_window_ms` (mitigated via persisted `accumulated_open_ms` in `Superblock`).

## 3. Trust Reductions
| Component | Untrusted For | Still Trusted / Required For | In the Wild |
|---|---|---|---|
| **Host / Sequencer** | Plaintext confidentiality before acceptance; sequence assignment; receipt/close authenticity; silent omission/injection/reordering | Packet delivery over USB; publishing `EpochClose`; running execution; staying powered on | Anyone with USB access can open/close empty epochs (availability limit: 8 stored epochs / ~82 intents, and each close burns one OWC unit). |
| **`hostlink` (`PID 9`, Xous)** | Reading `ordererd` RAM (`BOARD-TESTED` `Sv32`), reading keystore `132..1535` (`BOARD-TESTED`), burning OWC (`BOARD-TESTED`), I²C/IOX (`BOARD-TESTED`), all `BioOp`s (`HOST-TESTED` H1 patch; board re-test pending RC) | Framing HID bytes; **not** spawning processes via `CreateProcess` (`SOURCE-READ`) | Malicious USB host or compromised `hostlink` cannot extract keys or silently tamper with receipts, but can stall/DoS HID framing. |
| **`ordererd` (`PID 8`, Xous)** | — (Trusted core within non-custodian threat model) | Enforcing `suite=1;` validity/ordering rules, journaling before signing; parser fuzzed 1M cases; a panic elsewhere frees PID 8 and nothing restarts it; fail-closed, needs replug | A non-parser panic or hardware fault halts the notary until physical USB replug; boot-time storage corruption enters `SafeReadOnly` (`HOST-TESTED` T2.8). |
| **`boot0`/`boot1` + Hardware** | Non-custodian software bypass of `ordererd` protocol | Keystore/OWC/MMU silicon behavior under non-custodian threat model; developer-mode custodian stays out of scope (`BOARD-TESTED`) | Physical custodian in `DEVELOPER MODE` can flash custom UF2s and read RRAM slots `132..1535`; production requires locked signed boot. |

## 4. Availability & Lifetime Limits (`H4`)
- **Unauthenticated `OpenEpoch` / `CloseEpoch`:** Anyone on USB can open and close empty epochs without operator authentication, consuming `33` RRAM journal slots (`15` open + `18` close reserve) and `1` OWC increment per epoch.
- **Board lifetime:** `1,390` RRAM slots total (~`82` intents across 2 epochs, or `~8` empty epochs). The OWC is one-way: wiping software state (keystore slots `132..1535`) resets the stored epochs but never lowers the counter.
- **v0.3 Mitigation:** Operator-signed `OpenEpoch`/`CloseEpoch` is deferred to v0.3 (it requires a wire change, frozen in v0.2 per L8).
