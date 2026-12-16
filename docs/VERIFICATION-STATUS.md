# Verification Status — what is proven, where, and what is not (`docs/VERIFICATION-STATUS.md`)

**Purpose.** One page that answers, for every load-bearing claim in this repository: *was it actually
run, on what, and with what result?* It exists so that a judge, auditor or sequencer operator can tell
the difference between **demonstrated**, **emulator-only**, **source-read** and **untested** — without
reading the whole tree.

**Run of record:** 2026-12-15 on the development laptop (`rustc/cargo 1.100.1`,
`riscv32imac-unknown-xous-elf` sysroot installed), against `xous-core` @ `d1d4b9bca`
(`devcon8-workshop`) + the patches in `patches/`; and 2026-12-16 on physical Dabao silicon
(`GH52HY`, section 6).

Environment labels used below (the project's convention):

| Label | Means |
|---|---|
| `HOST` | Ran as an ordinary program/test on the laptop |
| `XOUS-HOSTED` | `cargo xtask dabao-emu`: the real Xous kernel + `ordererd` + `hostlink` compiled for the host, speaking the real IPC protocol; USB replaced by TCP |
| `EMU` | Host RV32/BIO simulator |
| `BOARD` | Ran on physical Dabao silicon |
| `SOURCE-READ` | Read out of source/manifest, not executed |
| `NOT-RUN` | Deliberately not executed yet |

---

## 1 · Green: everything that was executed

| # | Claim | Label | Command | Observed |
|---|---|---|---|---|
| 1 | Host crates build and every unit/conformance suite passes | `HOST` | `cargo test --workspace --release` (repo root) | **exit 0** (~119 s) |
| 2 | Firmware crates pass, including ChaCha20-at-rest wrap + legacy decode, RRAM slot budget, 1M-input no-panic | `HOST` | `cargo test --release --workspace` (in `firmware/`) | **exit 0** (~120 s) |
| 3 | Firmware cross-compiles for Baochip-1x | `HOST` (cross-compile) | `cargo build --release --target riscv32imac-unknown-xous-elf` | **exit 0** (~49 s) |
| 4 | Notary + transport wrap into flashable UF2s | `HOST` | `cargo xtask dabao <ordererd> <hostlink> --feature usb-bao1x/generic-hid` (in `../xous-core`) | **exit 0** (~288 s), `loader.uf2`/`xous.uf2`/`apps.uf2` produced |
| 5 | Contract logic incl. bond slashing | `HOST` (Foundry) | `forge test -vvv` (in `contracts/`) | **4/4 pass**: enroll/valid-close, fuzz reject-spam, `test_StakeAndSlashForBeaconFraud`, `test_StakeAndSlashForReorder` |
| 6 | Independent JS verifier + Honesty-Machine web tests | `HOST` | `node --test verifier/js/test_verify.mjs web/test_web.mjs` | **9/9 pass** |
| 7 | Independent Python verifier | `HOST` | `python -m pytest -q verifier/python` (project venv) | **8/8 pass** |
| 8 | **QR Version-3-L encoder is ISO/IEC 18004 conformant** (added this week) | `HOST` | `cargo test --release -p bio-frontpanel` (in `firmware/`) | **8/8 pass**, incl. format-info table for all 8 masks, data-codeword parity with the `qrcode` crate, **per-mask bitmap parity**, and best-mask selection |
| 9 | Full product lifecycle runs on the real Xous kernel | `XOUS-HOSTED` | `cargo xtask dabao-emu <ordererd.exe> <hostlink.exe>` + `glassctl` (TCP 127.0.0.1:7600) | `ping` → `enroll` (8-word fingerprint) → `epoch open` → 3 × `intent send` (3 receipts + `GO1.` tokens) → `probe-isolation` → `status` → `epoch close` → `export` → **both verifiers PASS** |
| 10 | The mid-epoch isolation probe does **not** end the epoch | `XOUS-HOSTED` | `glassctl probe-isolation` during an open epoch | `{"keystore_denied":true,"i2c_denied":true,"traps_caught":1,"epoch":1}` and the epoch still reported `state=Open accepted=3` afterwards |
| 11 | Early close is refused (anti front-running window) | `XOUS-HOSTED` | `glassctl epoch close` immediately after open | `device error (code=5): minimum epoch window not elapsed (334 ms < 1000 ms)`; the retry after the window closed cleanly |
| 12 | Receipts are portable and independently verifiable | `HOST` + `XOUS-HOSTED` | `glass_verify.py <bundle>` and `glassctl verify --bundle` on the exported bundle | `PASS` on device_id, `EpochOpen`/`EpochClose` signatures, rule hashes, beacon↔commitment, gapless sequence, transcript root, beacon-sorted order hash, 3 receipts |
| 13 | **New** `POST /api/probe/live-trap` and `GET /api/receipt/lookup` work against a live device | `XOUS-HOSTED` | `node bridge_probe.mjs http://127.0.0.1:8787 <token>` | **10/10 pass**; lookup returned a real `GO1.` token **and** `GO1C:1:1:8C10A7D87ED6:A0B59A6245AE` |
| 14 | **New** `POST /api/slash` drives a real chain | `HOST` (Anvil) + live bridge | `node slash_probe.mjs ...` with `GLASS_LOG_ADDR` set | `kind=stake` → **real tx** (block 4, gas 48 651), `sequencerBonds(device) = 1e18`, `BondStaked` emitted |
| 15 | Contract preconditions are enforced on-chain, not by the endpoint | `HOST` (Anvil) | same, with unsatisfied preconditions | `reorder`/`beacon` → **`EPOCH_NOT_ANCHORED`**; unenrolled device → **`UNENROLLED_DEVICE`** (surfaced as `502` with the revert reason) |
| 16 | Bridge refuses to act without authentication or origin, and fails closed without a contract address | `XOUS-HOSTED` | `bridge_probe.mjs` negative cases | missing token `401`, POST without `Origin` `403`, no `GLASS_LOG_ADDR` `503`, bad kind/hex/`value_wei` `400` |

## 2 · Not run (and what that costs)

| Item | Why it matters | Status |
|---|---|---|
| **Full write path on silicon for this lineage** (accept → receipt → close → export) | The current tree's firmware (ChaCha20 at-rest wrap, BIO co-witness, `GO1C` OLED QR, live trap) has host/emulator evidence for the whole lifecycle; the board reached epoch open but the unit is out of epochs | `NOT-RUN` - blocked by `MAX_STORED_EPOCHS` 8/8 on the development unit (section 6), not a failing test |
| `TRNG`, `BIO` witness exchange, `OWC` increment, journal write commit, suspend/resume | Only reachable through a successful write | `NOT-RUN` (section 6) |
| `GO1C` QR rendered on glass | The QR is the anti-USB-blackhole channel; the OLED identity page was seen, the QR page was not | `NOT-RUN` (host-rendered goldens only) |
| BIO cores running application logic on silicon | `firmware/bio-b0-fifo` (BIO pops `41`, adds 1, pushes `42` over FIFOs, no pins/BDMA/keystore) builds and is packaged, but was **never flashed** | `NOT-RUN` — the honest count is **0 of 4 BIO cores demonstrated on silicon** |
| Physical power-cut recovery for this lineage | 5× USB yanks were demonstrated on the older lineage | `NOT-RUN` here |
| IRIS die inspection | Out of scope without the rig; open RTL remains the inspectable layer | `NOT-RUN` |

Moved to *executed* by the 2026-12-16 board run (section 6): USB HID transport on silicon, keystore/RRAM/OWC **read** path, basic SH1106 OLED output, the read-only demo floor, and reply-path health after a refused write.

## 3 · Known limits that this repository does **not** hide

- **Packets dropped before the device get no receipt.** Censorship evidence ≠ guaranteed inclusion.
- **Operator downtime is visible, not attributable.**
- **No arbitrary EVM validation** (no balances, gas or state): fixed 256-byte intents only.
- **Developer mode is the shipping state.** A physical custodian can reflash a dev-signed UF2; the
  untrusted-host protections do not extend to them. `boot1` runs `DEVELOPER MODE`.
- **`boot_report_hash` / `build_id` are self-reported**; the verifiers print them as `INFO`/`UNCHECKED`
  unless pinned, and never call them attestation.
- **Ungated kernel/HAL surface** (documented in the v0.2 dossier and still true of `xous-core` at the
  pinned revision): `SysCall::CreateProcess` and `SysCall::RawTrng` have no caller-PID gate; kernel PID
  slot reuse skips `idx == 3` (i.e. `PID 4`), not `PID 8`; and `BioOp::CoreState` / `DmaWindows` /
  `IoConfig` are not PID-gated even though `InitCore` / `ClaimResources` / `ClaimDynamicPin` are. Impact
  of the ungated three is `UNKNOWN` (probes C5–C7 were never run).
- **BIO budget is small:** each core has a single **4 KiB** unified code+data+stack window
  (`HW_BIO_IMEM0..3_MEM`, 4 KiB each) and four 8-deep FIFOs on `x16..x19`; anything bigger needs the
  separately gated BDMA path, whose filters check physical RAM page frames rather than Sv32 PIDs.

## 4 · Reproduce it

Each evidence category, how to reproduce it, and what log you get:

| Category | What actually runs | Reproduce with | Log / evidence you get |
|---|---|---|---|
| **Host-only tests** | pure-Rust model/proto/conformance suites, firmware suites, both independent verifiers, ISO 18004 QR conformance | `cargo test --workspace --release`; `cd firmware; cargo test --release --workspace`; `node --test verifier/js/test_verify.mjs web/test_web.mjs`; `python -m pytest -q verifier/python` | each suite's `test result:` line and exit code on stdout |
| **Emulator tests** | the real Xous kernel + `ordererd` + `hostlink` compiled for the host, USB replaced by TCP | `cargo xtask dabao-emu <ordererd.exe> <hostlink.exe>` in `../xous-core`, then `glassctl --state-dir .state ...` | device replies on `127.0.0.1:7600`; the exported bundle checked by both verifiers |
| **Real hardware tests** | the same notary on Dabao silicon over USB HID | `glassctl --hid ping`, `status`, `diag`, `enroll`, `export`; `scripts/demo.sh` | the section 6 table; the `diag` flight recorder; per-command exit codes |
| **Real contract execution** | Foundry tests and a live Anvil chain driven by the bridge | `cd contracts; forge test -vvv`; `node slash_probe.mjs http://127.0.0.1:8787 <token>` with `GLASS_LOG_ADDR` set | forge pass/fail summary; the emitted tx hash/receipt from the probe |
| **Simulated demonstrations** | the in-browser state machine producing real signed artifacts, plus the UI demo lab | `glassctl serve` → open the UI → `07 Demo Lab`; or `node --test web/test_web.mjs` | the UI verdict panel and `web/verdicts.json` |

Copy-paste version:

```powershell
# 1. Host + firmware suites, contract suite, verifiers
cd <repo>;                     cargo test --workspace --release
cd firmware;                   cargo test --release --workspace
cd ../contracts;               forge test -vvv
cd ..;                         node --test verifier/js/test_verify.mjs web/test_web.mjs
python -m pytest -q verifier/python

# 2. Cross-compile and wrap the images
cd firmware;                   cargo build --release --target riscv32imac-unknown-xous-elf
cd ../../xous-core;            cargo xtask dabao ..\<repo>\firmware\target\riscv32imac-unknown-xous-elf\release\ordererd `
                                 ..\<repo>\firmware\target\riscv32imac-unknown-xous-elf\release\hostlink `
                                 --feature usb-bao1x/generic-hid

# 3. Live run (no board needed)
cd ../xous-core;               cargo xtask dabao-emu ..\<repo>\firmware\target\release\ordererd.exe `
                                 ..\<repo>\firmware\target\release\hostlink.exe
#   (relative paths matter: an absolute Windows path is parsed as name:path and both apps collapse to "C")
cd ..\<repo>;                  glassctl --state-dir .state ping; enroll; epoch open; intent send ...
```

On the board, the first action is always `audit` in the `boot1` console **before** flashing anything
(dev-signed images erase factory secrets and bump the `DEVELOPER_MODE` one-way counter).

## 5 · The claim this evidence supports (and nothing stronger)

> Glass Order is an order-and-receipt engine for fixed-schema signed intents on an open-silicon
> Baochip-1x board. It **was demonstrated end to end on the real Xous kernel in hosted mode**
> (acceptance receipts, committed-beacon ordering, epoch close, independent verification, mid-epoch
> isolation probe, on-chain bond staking), it **compiles for the chip**, its crypto, storage and
> recovery logic are **unit- and crash-tested on the host**, and its QR output is **conformant to
> ISO/IEC 18004**. It has been **re-verified on physical silicon for the read path and the reply path** (section 6); the write path could not be re-run because the development board has exhausted its 8 protocol epochs. It
> protects against an untrusted USB host and untrusted neighbour apps — not against a custodian who can
> reflash the board.

---

## 6 BOARD evidence, 2026-12-16 (Dabao GH52HY, Baochip-1x)

Run of record on physical silicon, firmware `fix/unbounded-external-calls` @ `41d314e`, pinned
`xous-core` checkout with `patches/0003` + `0004` applied. Tool: `glassctl --hid` and `scripts/demo.sh`,
no bridge attached (COM3 @ 1 Mbaud is used only by the bootloader).

| Claim | Label | Command | Observed |
|---|---|---|---|
| Device boots, USB enumerates, hostlink answers | `BOARD` | `glassctl --hid ping` | `OkPong` |
| Read path: status / descriptor / keystore+RRAM / OWC read | `BOARD` | `glassctl --hid status`, `enroll`, `export` | `status` epoch=8 state=Closed counter=8 (Epoch); `enroll` returns device_id; `export` writes epoch 8 |
| Flight recorder drains over HID | `BOARD` | `glassctl --hid diag` | ring visible, `state=IDLE` |
| OLED (I2C, SH1106) | `BOARD` | visual | fingerprint page and words displayed |
| Read-only demo floor | `BOARD` | `scripts/demo.sh` | Phase A 5/5 PASS |
| Reply path stays healthy after a failed write | `BOARD` | `demo.sh` + `ping` after | `epoch open` returns a real error (no wedge), `ping after` = `OkPong`, `diag` = `state=IDLE` |
| Write path (epoch open / intent / close) | `BOARD` | `demo.sh` | **BLOCKED: storage quota full** - board is at `MAX_STORED_EPOCHS` (8/8): `code=3 storage quota full` / `invalid state Full`. The failed opens burned no epoch. |
| TRNG, BIO witness exchange, OWC increment, journal write commit, suspend/resume | `NOT-RUN` | - | only reachable through a successful write; no free epoch remains on this unit |

**Case study resolution (moved here from the README).** The write-path wedge is fixed and the root
cause is board-proven: after `open_epoch` returned, the reply thread pushed a decorative status word
into the frontpanel BIO FIFO, and that MMIO write never returns while the frontpanel core is not
draining it - so the reply was never sent. The witness was ruled out along the way, and every external
call on the request path is now bounded (polling broker with a deadline for keystore/OWC and journal
access, witness exchange on its own thread, no BIO register access from the request path, crumbs
instead of blocking log IPC). Evidence: after a refused write, `diag` reports `state=IDLE` and `ping`
still answers (`OkPong`).
