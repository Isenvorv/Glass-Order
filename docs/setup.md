# Dabao & Emulator Setup (`docs/setup.md`)

## 1. Prerequisites
- Rust via `rustup` (`rustup update`), Python 3.10+, Foundry (`forge` / `anvil` / `cast`), Node 22+
- Side-by-side workspace layout:
  ```text
  dabao-chip/
  ├── xous-core/
  └── glass-order/
  ```

## 2. First-Time Board Check (`audit` BEFORE flashing!)
> **WARNING:** Flashing any self-built (developer-key-signed) `.uf2` image permanently erases factory secrets and increments the `DEVELOPER_MODE` one-way counter. Run `audit` in `boot1` first and save the output.

## 3. Board RRAM Budget
Hardware RRAM journal slots (`146..1536`, `1,390` slots total) hold **at most `64` intents in Epoch 1 + `~18` intents in Epoch 2 (`82` total)** (`4` prov + `15` open + `64×16` + `18` close = `1,061` slots in Epoch 1, leaving `329` slots for Epoch 2), and hardware OWC slot `128` **never resets** (`dev_archive_reset` is disabled in hardware `Epoch` mode):
- Run rehearsals in `XOUS-HOSTED` (`cargo xtask dabao-emu`) against temporary directories.
- On the physical Dabao board:
  1. **1× provisioning** (`glassctl --hid provision` + `glassctl --hid enroll --expect "<8 BIP39 words>"`),
  2. **1× short epoch (~8 intents)**,
  3. **Isolation probes (`glassctl --hid probe-isolation` + `glassctl --hid bench`).**
  4. Keep enrollment labeled `TOFU` until an attached **1.3" SH1106 OLED** (or second-PC UART console) displays the matching 8 BIP-39 fingerprint words out-of-band.
- **Never** run `dev-reset` on the physical board, and **never** yank the USB cable until the `TearAfterRecords` / `F2`–`F5` crash tests pass first.

## 4. Emulator-First Workflow
```bash
# In xous-core/:
cargo xtask dabao-emu ..\glass-order\firmware\target\release\ordererd.exe ..\glass-order\firmware\target\release\hostlink.exe
# Emulated device listens on TCP 127.0.0.1:7600
glassctl provision
glassctl enroll --expect "<word1> ... <word8>"
```

## 5. Applying Patches & Building Dabao Images
```bash
bash patches/apply-patches.sh ../xous-core
cd firmware
cargo build --release --target riscv32imac-unknown-xous-elf
cd ../../xous-core
cargo xtask dabao ../glass-order/firmware/target/riscv32imac-unknown-xous-elf/release/ordererd ../glass-order/firmware/target/riscv32imac-unknown-xous-elf/release/hostlink --feature usb-bao1x/generic-hid
```
- **Live isolation probe:** run `glassctl --hid probe-isolation` (or build `hostlink` with `--features hostile-probe` and run `glassctl --hid probe`). Expect `DENIED` on keystore slot `132`, `Sv32 LoadPageFault` reading `ordererd` canary `vaddr`, and `DENIED` on `_bao1x-i2c_`.
- **Positive control (shared memory):** build `ordererd` + `hostlink` with `--features shared-canary-control` (+ `hostile-probe`) to confirm the canary string `GLASS-CANARY-v2:...` is read when explicitly shared via `MemoryRange`.
- **Broken ACL controls:** pass `--feature keystore/insecure-open-appkeys` or `--feature bao1x-hal-service/insecure-open-i2c` to `cargo xtask dabao` to test the negative failure paths; never run real epochs on probe/insecure builds.

## 6. Clean Twin-Build Recipe (`B1` — `WIN-LOCAL`; awaiting `CI-LINUX` for `reproducible`)
- **Scope:** Same-machine reproducible on Windows (`rustc` / `xous-core` @ `d1d4b9bca6300468f9c1392ec8696820c2778da8` + `patches/0001-xous-core-dabao.patch`). Ubuntu Linux (`B1b`) is `NOT-RUN` (no Docker or WSL Ubuntu distro on host).
- **Shipped trio (`v0.2-validated-board`):** Labelled **board-validated archive** (`release/apps.uf2` `432a12ab...`, `loader.uf2` `d43a0f07...`, `xous.uf2` `2482623e...`).
```bash
SOURCE_DATE_EPOCH=1700000000 bash scripts/reproduce.sh
```
