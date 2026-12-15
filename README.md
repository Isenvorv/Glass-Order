# Glass Order

**A private sequencer can still censor you — Glass Order just makes it leave a receipt.**

Glass Order is an open-silicon **order-and-receipt engine** for private sequencers, built for **Dabao (Baochip-1x, RISC-V RV32IMAC)** running the **Xous** microkernel. Instead of trusting an opaque cloud server or black-box TEE to order transactions fairly, users encrypt fixed-size (`256`-byte) intents directly to a small, inspectable chip on a desk.

---

## Why This Exists (A Quick Real-Life Story)

Imagine a private rollup sequencer — call the operator **Mallory** — running an encrypted mempool. Alice, Bob, and Carol each send in a sealed transaction. Five seconds later, Bob's trade is missing from the published block, and Mallory shrugs:
- *"Your transaction never arrived."*
- *"The block filled up."*
- *"Carol's was already waiting first."*

A valid ZK or state-transition proof only proves the published block executed cleanly — it **never** proves Mallory didn't quietly drop Bob, sneak in her own trade, or reorder two intents after peeking.

**Glass Order puts a tiny transparent clerk in front of execution:**
1. Alice, Bob, and Carol encrypt fixed-size (`512`-byte) cells directly to the Dabao chip. Mallory's host software (`hostlink`, `PID 9`) only sees opaque ciphertext.
2. Inside an MMU-isolated Xous process (`ordererd`, `PID 8`), the chip decrypts, validates strict Ed25519 signatures, wraps `intent_bytes` at rest with `ChaCha20` (`KIND_INTENT_ACCEPTED_ENC = 6`, `0` extra RRAM slots), stamps a hardware witness via **BIO Core 0**, and returns a signed **`GO1.` receipt** (rendered as a Web QR and a **`58×58` `GO1C` QR** directly on the physical OLED so even a USB-blackhole host cannot hide it).
3. If Mallory's USB transport tries to probe keys, hijack the OLED, or inspect `ordererd` RAM mid-epoch (`probe-isolation` / `Live Sv32 MMU Trap`), a sacrificial `CreateProcess` probe hits a hardware **`Sv32 LoadPageFault`**, Keystore/I²C deny `PID 9`, and the SH1106 OLED flashes `!! MMU TRAP CAUGHT !!` while the open epoch continues untouched.
4. At epoch close, the chip reveals a hardware TRNG beacon (`GO-ORD-v2`), deterministically shuffles the accepted set, signs the final order, and anchors it to **`GlassLog.sol`** — where native EVM `0x02` `sha256` slashing (`slashForReorder`, `slashForBeaconFraud`) penalizes staked sequencer bonds on-chain.

---

## Why Open Silicon Matters Here (Baochip-1x & Dabao)

Running a sequencer notary inside a proprietary cloud TEE still asks users to trust closed silicon, closed firmware, and an operator's power switch. **Baochip-1x** (TSMC 22nm open-silicon SoC on the **$9-class Dabao board**) changes what a small Web3 security device can prove:

- **Hardware MMU (`Sv32` via VexRiscv + Xous):** Unusual in a microcontroller-class chip, Xous gives `ordererd` (`PID 8`) its own virtual address space, isolating decrypted intents, signing keys, and the uncommitted shuffle beacon from the untrusted USB transport (`hostlink`, `PID 9`).
- **Dual-Core 700 MHz BIO Co-Processor (`ordererd`):** **BIO Core 0** folds each accepted `tx_id` with its hardware cycle counter (`x31`) over the `Fifo1`/`Fifo2` (`x17`/`x18`) registers; **BIO Core 1** drives live hardware status/SOS pulses on `PB4`/`PB5`. Host-tested only so far — see `docs/VERIFICATION-STATUS.md` for its silicon status.
- **Integrated RRAM + One-Way Counter (`OWC 128`):** Keystore slots (`132..1535`) and hardware monotonic counters persist across power cuts and reflashes — rewinding a storage snapshot immediately triggers `SafeReadOnly`. New intents are `ChaCha20`-wrapped at rest with zero slot overhead while staying backward-compatible with legacy records.
- **Hardware TRNG & PID-Gated SH1106 OLED (`PB11`/`PB12`, `0x3C`):** TRNG entropy commits the unbiased shuffle beacon (`GO-BEACON-v2`), and HAL ACLs restrict the `128×64` OLED to `PID 8`, giving users an out-of-band fingerprint, trap alert, and `58×58` `GO1C` receipt QR the host PC cannot forge.
- **Inspectable Stack:** From the Rust notary and Xous microkernel down to the open-source RTL of Baochip-1x's data-computing blocks, the ordering boundary is auditable instead of "trust us."

---

## Quickstart

### 0. One Command (Recommended)
```bash
./play.sh          # Linux, macOS, Git Bash: build what is missing, boot the emulator, open the UI
.\play.ps1         # Windows PowerShell: the same, with no bash needed
```
`play.sh` / `play.ps1` build what is missing, start the hosted Xous emulator when a sibling
`xous-core` checkout exists, wait for `PING`, `provision` + `enroll`, print the tokenized URL and
open it, then run the bridge in the foreground. When the emulator is unavailable they say so and
serve browser-only mode instead. Preflight with `./scripts/check-env.sh` or
`.\scripts\check-env.ps1`.

The token only ever appears in the URL fragment, because the bridge deliberately rejects `?token=`
(`docs/bridge-api.md`). Troubleshooting any of this: `docs/TROUBLESHOOTING.md`.

### 1. Web UI + Playable Toy Mode (No Hardware Required)
```bash
cargo run --release -p glassctl -- serve --port 8787 --web-dir web
```
Open the tokenized `http://127.0.0.1:8787/#token=...` URL printed in your terminal.
- **With Dabao (`--hid`):** Opens directly on the **Live Hardware Notary** console with **Ping Live Board & OLED**, **Live Sv32 MMU Trap**, **Blackhole USB Receipt** simulation, and a **Try Playable Toy** toggle.
- **Scannable Receipts:** Every `GO1.` receipt renders a QR code linking to `verifier/js/receipt.html#GO1.<token>` (and `receipt.html` also parses compact `GO1C:` locators scanned from the physical OLED).

### 2. CLI Against Dabao Hardware (No Web UI)
```bash
# Pin the 8-word fingerprint shown on the device OLED / console
cargo run --release -p glassctl -- --hid enroll --expect "<8-word-fingerprint>"

# Open epoch -> submit encrypted intent -> test live Sv32 isolation -> close -> export -> verify
cargo run --release -p glassctl -- --hid epoch open
cargo run --release -p glassctl -- --hid intent send --user alice --message "transfer 5"
cargo run --release -p glassctl -- --hid probe-isolation
cargo run --release -p glassctl -- --hid epoch close
cargo run --release -p glassctl -- --hid export --epoch 1 --out ./ep1
cargo run --release -p glassctl -- verify --bundle ./ep1
```

### 3. Run Tests
```bash
cargo test --workspace --release
cargo test --release --manifest-path firmware/Cargo.toml --workspace
python -m pip install -e "./verifier/python[dev]" && python -m pytest -v verifier/python
node --test verifier/js/test_verify.mjs web/test_web.mjs
cd contracts && forge test -vvv
```

All of the above in one shot, with one log per gate and honest `SKIP`s where a tool is absent:
```bash
bash scripts/gates.sh              # or: bash scripts/gates.sh g_A g_emu
```
Each gate writes `target/gates/<name>.log` and the runner writes `target/gates/SUMMARY.txt`.

### 4. Rebuild Dabao Firmware (`riscv32imac-unknown-xous-elf`)
`firmware/*/Cargo.toml` resolves Xous crates against a pinned sibling checkout at `../xous-core`:
```bash
REPO="$(git rev-parse --show-toplevel)"   # run this from inside this checkout
git clone https://github.com/betrusted-io/xous-core ../xous-core
git -C ../xous-core checkout d1d4b9bca6300468f9c1392ec8696820c2778da8
./patches/apply-patches.sh ../xous-core
cargo build --release --target riscv32imac-unknown-xous-elf --manifest-path firmware/Cargo.toml -p ordererd -p hostlink
cd ../xous-core
cargo xtask install-toolkit --force --no-verify   # if riscv32imac-unknown-xous-elf sysroot is not installed
cargo xtask dabao "$REPO/firmware/target/riscv32imac-unknown-xous-elf/release/ordererd" \
                  "$REPO/firmware/target/riscv32imac-unknown-xous-elf/release/hostlink" \
                  --feature usb-bao1x/generic-hid
```
Absolute paths work because `patches/apply-patches.sh` now also applies `patches/0002-xous-core-xtask-app-paths.patch`;
without it, pass paths relative to `../xous-core` or the second app can be dropped silently
(`docs/TROUBLESHOOTING.md`).

---

## What's Inside

| Path | Purpose |
| :--- | :--- |
| `crates/glass-proto` | Fixed-offset binary wire format, `GO-ORD-v2` beacon sort, `GO1.` tokens |
| `crates/glass-model` | Core state machine, relative `OWC` anti-rollback, authenticated journal replay |
| `crates/glassctl` | Host CLI (`--hid` / `--tcp`), `probe-isolation`, and loopback bridge (`serve`, `/api/qr`) |
| `firmware/ordererd` | `PID 8` isolated notary (`ChaCha20` RRAM wrap, BIO Core 0/1, OWC 128, TRNG, SH1106 `0x3C` OLED + `58×58` `GO1C` QR) |
| `firmware/hostlink` | `PID 9` untrusted USB HID (`1d50:6197`) / TCP transport + `TYPE_LIVE_TRAP` child probe |
| `firmware/bio-frontpanel` | SH1106 OLED driver, `no_std` QR v3 (`qr_v3.rs`), and BIO front-panel program |
| `contracts/` | `GlassLog.sol` on-chain anchor + EVM `0x02` `sha256` bond slashing + Foundry tests |
| `verifier/` | Independent browser/Node (`glass_verify.mjs`, `receipt.html`) & Python (`glass_verify.py`) verifiers |
| `web/` | Live Hardware Notary Web UI + Playable Toy browser simulation |
| `play.sh` / `play.ps1` | One-command launcher (bash / PowerShell); build, boot the emulator, enroll, serve |
| `gates/` + `scripts/gates.sh` | Gate suite: host, firmware, verifiers, web/bridge, Foundry, BIO witness, OLED, claims-lint, end-to-end emulator |
| `docs/` | `setup.md`, `bridge-api.md`, `TROUBLESHOOTING.md`, `SILICON.md`, `BIO_WITNESS.md`, `VERIFICATION-STATUS.md`, protocol/journal formats |

---

## Honest Verification Status & Boundaries

> **Authoritative matrix: [`docs/VERIFICATION-STATUS.md`](docs/VERIFICATION-STATUS.md)** — every claim below listed with its command, observed result, and whether it ran on the host, in the hosted Xous emulator, on the RISC-V cross-compile, or on physical silicon.

- **Verified end to end on the real Xous kernel in hosted mode (`XOUS-HOSTED`, 2026-12-15):** `ping` → `enroll` (8-word fingerprint) → `epoch open` → `3` accepted intents with `GO1.` receipts → mid-epoch `probe-isolation` (keystore + I²C denied, `traps_caught=1`, the epoch stays **open**) → `epoch close` (an early close is correctly refused when the device-logical window hasn't elapsed) → `export` → **both independent verifiers PASS**, and each states what it does not prove (`UNCHECKED` / `UNMEASURED`). The bridge endpoints were exercised live: `POST /api/probe/live-trap`, `GET /api/receipt/lookup` (returned a real `GO1.` token and the matching `GO1C:1:1:8C10A7D87ED6:A0B59A6245AE` locator), and `POST /api/slash`, which produced a **real Anvil transaction** (`BondStaked`, `sequencerBonds = 1e18`) while unsafe calls were rejected **by the contract** (`EPOCH_NOT_ANCHORED`, `UNENROLLED_DEVICE`) and unauthenticated/origin-less requests were refused (`401`/`403`/`503`).
- **Verified on host, Foundry & RISC-V cross-compile (`HEAD`):** Workspace Rust suites, `1M`-input decoder fuzzing, `ChaCha20` RRAM wrap & legacy recovery unit tests, ISO/IEC 18004 QR conformance (format table, bit packing, **per-mask bitmap parity** and best-mask choice vs the `qrcode` crate), Python/JS verifier suites (`8/8` + `9/9`), `GlassLog.sol` (`4/4` incl. reorder/beacon slashing & 256 fuzz runs), and `riscv32imac-unknown-xous-elf` ELF builds for `ordererd` + `hostlink`.
- **Launcher & app-path bugs found and fixed (`HOST-TESTED`, 2026-12-15):** `play.sh` used to hardcode the checkout name (`../glass-order/...`) and set two environment variables **no code reads** (`GLASS_ORDER_HOSTLINK_LISTEN`, `GLASS_ORDER_ALLOW_DEV_RESET`), so a `GLASS_ADDR` override silently waited 40s and fell back to browser-only mode. `scripts/demo.sh` had the same hardcoded path in three places. Paths now come from `scripts/lib-paths.sh`, the launcher names the variables the firmware actually reads, and a Windows launcher (`play.ps1`) exists so bash is optional. `gates/g_emu_e2e.sh` boots a second emulator with **absolute** app paths and fails if no device answers or a duplicate package name is reported — the regression test for `patches/0002-xous-core-xtask-app-paths.patch`, which stops a Windows drive letter from being parsed as `name:path` and silently dropping an app.
- **BIO witness reports its cycle stamp (`HOST-TESTED`):** the witness core replies `(tx_word XOR x31) + 1`, so `ordererd` logs `BIO_WITNESS epoch=… seq=… tag=0x… cycles=0x…` by exact recovery rather than approximation, and `BIO_WITNESS_TIMEOUT` when the core does not answer. Protocol, FIFO word layout and the tests: `docs/BIO_WITNESS.md`.
- **Every OLED page renders with no hardware attached (`HOST-TESTED`):** `cargo run -p bio-frontpanel --features std --example oled_preview` prints all eight `ScreenPage` variants as ASCII art.
- **Claims are linted (`HOST-TESTED`):** `scripts/claims-lint.sh` rejects unsupported overclaims
  with a built-in negative control (a seeded overclaim file must fail), and this repository's
  markdown passes. Honest statements of a limitation are deliberately not flagged — mark the line
  `claims-lint:allow` when a flagged word is intentional, and add the word to
  `scripts/claims-lint.sh` when the project genuinely wants it banned.
- **Previously verified on physical Dabao silicon (`GH52HY`):** TRNG provisioning, RRAM persistence & `5×` USB power-cut recovery (`OWC 128`), `PID 9 → PID 8` `Sv32 LoadPageFault` & Keystore/I²C/IOX/BIO ACL denials, `smoke-runner` BIO ladder (`witness-bench`, `bio-panel`, `bio-fifo`), and SH1106 `0x3C` `41/41` I²C ACK. Re-flashed and re-verified on physical silicon (2026-12-16): boot, USB HID, the read path (`status`/`enroll`/`export`/`diag`), the OLED, and the reply path after a refused write. A 1-epoch live write could not be run because this unit has exhausted its 8 stored epochs (`MAX_STORED_EPOCHS`); see `docs/VERIFICATION-STATUS.md` §6.
- **Crypto execution:** Ed25519 (`verify_strict`), X25519, (X)ChaCha20(-Poly1305), and SHA-256 run in pure Rust on the RV32IMAC core (`ComboHash`/`PKE` hardware engines are not used).
- **Explicit non-claims:**
  - Does **not** prove pre-delivery arrival if the host drops a packet before USB HID (`SILENCE`).
  - Does **not** stop an operator from turning the machine off (`Liveness`) or prevent a physical custodian from reflashing dev UF2s while `boot1` is in `DEVELOPER MODE`.
  - Does **not** validate arbitrary EVM state, balances, or gas.
  - `PostureV1` and `build_id` are self-reported firmware fields, not hardware-rooted attestation.

---

## License

[LICENSE](LICENSE)

## Case study: the write-path wedge

**Symptom.** Every write op (open/intent/close/bench) hangs and never replies; afterwards all requests die until replug (`BOARD-TESTED`, prior session). Read-only ops never hang. The flight recorder's last executed breadcrumb is the keystore OWC read inside the op, with nothing after it. In the one observed case, the next boot showed epoch 8 `Closed` - the journal tail was unchanged, so nothing committed and the hang is before `append_record` completes, or in the reply path. The witness sat in that window as the leading candidate; it was later ruled out on hardware - the wedge was the reply path's BIO FIFO write (see the finding below).

**Architecture in five bullets.**
- `ordererd` (PID 8) owns the signing keys, RRAM keystore and one-way counter; it writes journal -> superblock -> sync before releasing any signed reply.
- `hostlink` (PID 9) owns USB HID and is denied ordererd's memory, keystore and BIO; it cannot become ordererd.
- A flight recorder (32-entry ring) records entry and exit around every external call; `glassctl --hid diag` reads it back.
- A bulkhead in `hostlink` answers `ping` and `TYPE_DIAG` from its own buffers on a worker thread with a 3 s deadline, so a stuck main loop is still interrogable.
- The display is fully isolated: a lossy mailbox feeds a thread that alone owns the panel and the I2C bus.

**Instrumentation -> finding -> bounded fix -> evidence.** Through two live hangs the bulkhead kept answering; the ring located the stall at the OWC read with no exit, and bounding every external call with a deadline and a typed error removed that class of wedge. The final root cause was found on hardware (2026-12-16): after `open_epoch` returned, the reply thread pushed a decorative status word into the frontpanel BIO FIFO, and that MMIO write never returns while the frontpanel core is not draining it - so the reply was never sent. The fix removes every BIO register access from the request path (the witness exchange stays queued on its own thread). Board-proven: a refused write now returns a real error, `diag` reports `IDLE`, and `ping` still answers afterwards.

```mermaid
graph TD
  HOST[glassctl HID] -->|120 s deadline| HL[hostlink bulkhead]
  HL -->|3 s deadline| ORD[ordererd main loop]
  ORD -->|broker deadline| OWC[keystore OWC read]
  OWC -->|off-path thread| WIT[witness FIFO exchange]
  ORD -->|broker deadline| APP[journal append]
  APP --> SYNC[superblock persist + sync]
  SYNC --> REPLY[reply enqueue]
  REPLY --> HL
  ORD -.->|lossy try_send| MAIL[display mailbox]
  MAIL --> OLED[OLED thread owns I2C]
  HL -.->|15 s stuck| WDT[CPU reboot request]
```

Every edge is bounded now: the keystore/OWC and journal calls run through a polling broker with a deadline, the witness exchange runs on its own thread, and nothing on the request path touches BIO registers.

**Fault-injection matrix** (host-side; not yet run - see `docs/VERIFICATION-STATUS.md` for the honest state):

| Injected fault | Expected |
|---|---|
| witness timeout | typed error within deadline, device responsive, ping OK, next op succeeds |
| quota call stall | typed error within deadline, no partial commit |
| display tx 500 ms | display degraded, ordererd unaffected, ping OK, display recovers later |
| worker sleep 60 s | STUCK at 3 s, ping answered |

**`scripts/demo.sh`** runs read-only steps first, then the write path, each call under `timeout 25`, and reports `DEGRADED` instead of aborting. Sample run, against a host stub that answers reads and hangs writes (no device involved):

```text
== Phase A: read-only (the guaranteed floor) ==
  PASS  ping                   OkPong
  PASS  status                 [ok] epoch=8 state=Closed rollback=false accepted=0 ...
  PASS  diag                   state=IDLE deadline_ms=3000 last=none ring=n=0
  PASS  enroll                 Enrolled device_id: 2f98... fingerprint: [...]
  PASS  export                 [ok] exported epoch 8 (0 intents, 0 receipts)

== Phase B: write path (may wedge) ==
  HANG  epoch open             no reply in 2s
  HANG  submit 1               no reply in 2s
  HANG  submit 2               no reply in 2s
  HANG  submit 3               no reply in 2s
  HANG  epoch close            no reply in 2s
  FAIL  get receipt            no tx id captured from the submit output
  PASS  ping after             OkPong

================================
SUMMARY: 6/12 passed (6 failed)
  Phase A read-only : 5/5
  Phase B write path: 1/7
  STATUS: DEGRADED - read path clean, write path wedges (known, diagnosed)
================================
```

