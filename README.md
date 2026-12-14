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
- **Dual-Core 700 MHz BIO Co-Processor (`ordererd`):** **BIO Core 0** folds each accepted `tx_id` with its hardware cycle counter (`x31`) over `x17`/`x18` FIFOs; **BIO Core 1** drives live hardware status/SOS pulses on `PB4`/`PB5`.
- **Integrated RRAM + One-Way Counter (`OWC 128`):** Keystore slots (`132..1535`) and hardware monotonic counters persist across power cuts and reflashes — rewinding a storage snapshot immediately triggers `SafeReadOnly`. New intents are `ChaCha20`-wrapped at rest with zero slot overhead while staying backward-compatible with legacy records.
- **Hardware TRNG & PID-Gated SH1106 OLED (`PB11`/`PB12`, `0x3C`):** TRNG entropy commits the unbiased shuffle beacon (`GO-BEACON-v2`), and HAL ACLs restrict the `128×64` OLED to `PID 8`, giving users an out-of-band fingerprint, trap alert, and `58×58` `GO1C` receipt QR the host PC cannot forge.
- **Inspectable Stack:** From the Rust notary and Xous microkernel down to the open-source RTL of Baochip-1x's data-computing blocks, the ordering boundary is auditable instead of "trust us."

---

## Quickstart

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

### 4. Rebuild Dabao Firmware (`riscv32imac-unknown-xous-elf`)
`firmware/*/Cargo.toml` resolves Xous crates against a pinned sibling checkout at `../xous-core`:
```bash
git clone https://github.com/betrusted-io/xous-core ../xous-core
git -C ../xous-core checkout d1d4b9bca6300468f9c1392ec8696820c2778da8
./patches/apply-patches.sh ../xous-core
cargo build --release --target riscv32imac-unknown-xous-elf --manifest-path firmware/Cargo.toml -p ordererd -p hostlink
cd ../xous-core
cargo xtask install-toolkit --force --no-verify   # if riscv32imac-unknown-xous-elf sysroot is not installed
cargo xtask dabao ../glass-order/firmware/target/riscv32imac-unknown-xous-elf/release/ordererd ../glass-order/firmware/target/riscv32imac-unknown-xous-elf/release/hostlink --feature usb-bao1x/generic-hid
```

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

---

## Honest Verification Status & Boundaries

- **Verified on host, Foundry & RISC-V cross-compile (`HEAD`):** Workspace Rust suites, `1M`-input decoder fuzzing, `ChaCha20` RRAM wrap & legacy recovery unit tests, `qr_v3` unit tests, Python/JS verifier parity (`8/8` + `9/9`), `GlassLog.sol` (`4/4` incl. reorder/beacon slashing & 256 fuzz runs), and `riscv32imac-unknown-xous-elf` ELF builds for `ordererd` + `hostlink`.
- **Previously verified on physical Dabao silicon (`GH52HY`):** TRNG provisioning, RRAM persistence & `5×` USB power-cut recovery (`OWC 128`), `PID 9 → PID 8` `Sv32 LoadPageFault` & Keystore/I²C/IOX/BIO ACL denials, `smoke-runner` BIO ladder (`witness-bench`, `bio-panel`, `bio-fifo`), and SH1106 `0x3C` `41/41` I²C ACK. Physical re-flash & 1-epoch live silicon verification of the unified `ChaCha20`-wrap + `ordererd` BIO + `58×58` OLED QR + `TYPE_LIVE_TRAP` bundle awaits hardware plug-in.
- **Crypto execution:** Ed25519 (`verify_strict`), X25519, (X)ChaCha20(-Poly1305), and SHA-256 run in pure Rust on the RV32IMAC core (`ComboHash`/`PKE` hardware engines are not used).
- **Explicit non-claims:**
  - Does **not** prove pre-delivery arrival if the host drops a packet before USB HID (`SILENCE`).
  - Does **not** stop an operator from turning the machine off (`Liveness`) or prevent a physical custodian from reflashing dev UF2s while `boot1` is in `DEVELOPER MODE`.
  - Does **not** validate arbitrary EVM state, balances, or gas.
  - `PostureV1` and `build_id` are self-reported firmware fields, not hardware-rooted attestation.

---

## License

[LICENSE](LICENSE)
