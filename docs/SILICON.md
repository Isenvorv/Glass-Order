# Silicon Surface (`docs/SILICON.md`)

Which hardware blocks this project actually uses, and how each one was verified.

**This file is hand-maintained and describes the code in this repository.** The earlier
archive (`_recovery/dossier-v0.2/docs/SILICON.md`) is a *generated* table for a different,
earlier lineage: it carries `BOARD-TESTED` rows from a v0.2 build whose BIO program, panel
wiring and journal layout are not the ones shipped here. Do not merge the two: read the
`Evidence` column below, which names the command or file that supports each row.

Labels (same vocabulary as `docs/VERIFICATION-STATUS.md`):

| Label | Means |
| --- | --- |
| `BOARD-TESTED` | observed on physical Baochip-1x silicon, with recorded output |
| `XOUS-HOSTED` | observed in the hosted Xous emulator (`cargo xtask dabao-emu`) |
| `EMU-TESTED` | exercised through the emulator or a captured fixture |
| `HOST-TESTED` | unit/integration tests on the host, no Xous involved |
| `SOURCE-READ` | established by reading the code; not executed |
| `NOT-RUN` | not attempted |
| `NOT USED` | deliberately not used, with the reason |

## 1. Block-by-block status

| Block | Status | Evidence | Notes |
| --- | --- | --- | --- |
| **BIO cores** (witness + front panel) | `HOST-TESTED`, `NOT-RUN` on silicon | `cargo test -p glass-model --release witness`; `cargo test --manifest-path firmware/Cargo.toml -p bio-frontpanel --release`; `gates/g_T4_witness.sh` | The witness program (x17/x31 → x18 on `Fifo1`/`Fifo2`) and the front-panel program (`Fifo0` → `PB4`/`PB5`) build and are covered by a FIFO simulator plus a 1M-receipt differential oracle. **Neither has ever been loaded onto a BIO core in this lineage.** |
| **`sha2` / `curve25519-dalek` / `aes` accelerators** | `NOT USED` | `CRYPTO.md`; `crates/glass-model`, `firmware/ordererd` dependency list | The notary is pure Rust: SHA-256, Ed25519 (`verify_strict`), X25519+HKDF-SHA256, XChaCha20-Poly1305. No accelerator is claimed, so no accelerator result is claimed either. |
| **TRNG** | `SOURCE-READ` | `firmware/ordererd/src/main.rs` (`XousEntropy(trng::Trng::new(xns)…)`); `xous-core` `trng` service | Used read-only through the Xous API in the `target_os = "xous"` build. The v0.2 archive has board evidence; this lineage does not. |
| **Keystore** | `SOURCE-READ`, `EMU-TESTED` (denial path) | `SLOT_CANARY`/`read_app_key`/`write_app_key` in `ordererd`; `gates/g_emu_e2e.sh` | Per-PID app keys in RRAM; the OWC canary lives in the app-key slot space. In the hosted run, `hostlink` reading slot 132 is `DENIED` — that is the *emulator's* ACL, so treat it as `EMU-TESTED`, not silicon. |
| **One-way counter (OWC)** | `SOURCE-READ` | `read_owc_ro`/`read_posture_v1` in `ordererd` | Slot 128 is read for the epoch counter and for `PostureV1`. In the emulator the counter is a **file** counter (`FileCounter`, mode `DevelopmentSimulated`), which is why emulator runs print `(DevelopmentSimulated)` — that is not an OWC measurement. |
| **MMU / Sv32 isolation** | `EMU-TESTED`, `NOT-RUN` on silicon | `gates/g_emu_e2e.sh` (`probe-isolation` asserts `keystore_denied`, `i2c_denied`, `traps_caught=1`, and that the epoch keeps accepting) | The *reporting* path, the ACL denials and the "epoch survives" behaviour are exercised end-to-end. A real hardware `LoadPageFault` on this lineage has **not** been produced; in the emulator no child process is actually spawned. |
| **USB transport** | `SOURCE-READ`, `XOUS-HOSTED` (framing) | `firmware/hostlink/src/main.rs`; `gates/g_emu_e2e.sh` drives the same framing over TCP | Length-prefixed frames and the 64-byte HID report layer are implemented; the hosted run replaces USB with TCP on 127.0.0.1, so the HID layer itself is `NOT-RUN`. |
| **I2C + SH1106 OLED (optional)** | `SOURCE-READ` (gate), `HOST-TESTED` (renderer) | i2c PID gate in `xous-core/services/bao1x-hal-service`; `cargo run -p bio-frontpanel --features std --example oled_preview`; `gates/g_T5_oled.sh` | All eight pages render and are asserted non-blank on the host. The physical panel is an optional external part and has never displayed a page in this lineage. |
| **Capacitive touch (PB1)** | `NOT-RUN` | `firmware/smoke-runner`, `firmware/bio-frontpanel` | Scaffolded as a pin in the smoke ladder; no board run. |
| **RRAM journal** | `SOURCE-READ`, `HOST-TESTED` (slot math) | `firmware/ordererd/src/rram_storage.rs` (16 slots/record, wrapped-intent slot test); `docs/journal-format.md` | The wrapped-intent record provably fits the same 16 slots as the legacy record, and no plaintext remains in the raw slots — both are host tests. Silicon durability (`sync()` across power loss) is `NOT-RUN`. |
| **IRIS** | `NOT USED` | — | No camera/IRIS peripheral is present or used on this target. Die genuineness is therefore not provable by this project, and the verifier says so. |

## 2. What the honest summary is

* The **cryptography, the ordering rules, the journal format, the QR encoder and the panel
  renderer** are `HOST-TESTED`; the **protocol** and the **isolation reporting path** are
  `XOUS-HOSTED`/`EMU-TESTED`.
* The **silicon-specific** behaviours — BIO cores executing the witness/front-panel programs,
  a real Sv32 page fault, RRAM durability, the I2C panel, USB HID — are all `NOT-RUN` in this
  lineage. Nothing in this repository should be read as reporting a board result for them.
* No hardware accelerator is used, so no accelerator claim is made.

## 3. Promoting a row from `NOT-RUN` to `BOARD-TESTED`

Run the recipe in `docs/VERIFICATION-STATUS.md` §4 on a physical Dabao, then keep the raw
output. Concretely, for a first flash:

```bash
glassctl --hid audit                 # FIRST, and save this output: flashing erases factory secrets
# flash loader/xous/apps, then:
glassctl --hid enroll                # writes the 8 words to the panel: compare them by eye
glassctl --hid epoch open
glassctl --hid intent send --user alice --message "bring-up"
glassctl --hid probe-isolation        # expect DENIED + a trap, and the epoch still open
glassctl --hid status
glassctl --hid epoch close
glassctl --hid export --epoch 1 --out ./bringup
glassctl verify --bundle ./bringup
python verifier/python/glass_verify.py ./bringup --expect-device-id <words-derived id>
```

Promote a row only when you have the captured output, and record **which** artifacts were
flashed (hashes) next to it. A row moves on evidence, not on intent.
