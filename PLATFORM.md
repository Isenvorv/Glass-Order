# Platform Reference (`PLATFORM.md`)

## 0. Pinned `xous-core` Revision & Patches
- **Upstream base commit:** `betrusted-io/xous-core` rev **`d1d4b9bca`** (`dabao: generic HID USB, prebuilt apps in the detached image, dabao-emu`).
- **Xous PID assignment & single gate constant:** Kernel + init services inside `xous.img` occupy **PIDs `1..7`** (`1: kernel`, `2: xous-ticktimer`, `3: keystore`, `4: xous-log`, `5: xous-names`, `6: usb-bao1x`, `7: bao1x-hal-service`), and detached `apps.uf2` follow (`8: ordererd`, `9: hostlink`). All IPC ACLs and `ordererd` startup assertion (`PID_GATE_OK`) share `bao1x_api::GLASS_ORDERER_PID = 8`.
- **Patches (`patches/0001-xous-core-dabao.patch`, applied via `patches/apply-patches.sh`):**
  1. `libs/bao1x-api/src/lib.rs`: exports shared constant `GLASS_ORDERER_PID: u32 = 8`.
  2. `services/keystore/Cargo.toml` & `services/keystore/src/platform/baosec/server.rs`: enforce `caller_pid == Some(bao1x_api::GLASS_ORDERER_PID)` on `AppKeyOp` slots `>= 132` and `IncOneWayCounter` slots `>= APP_OWC_BEGIN (128)`, avoid `.unwrap()` panics on malformed `AppKey`/`SwapEncryptCall` IPC buffers, and add opt-in negative-control feature `insecure-open-appkeys`.
  3. `services/usb-bao1x/src/hw.rs`: flush queued raw HID TX reports when USB IN endpoint space reopens cleanly on `WouldBlock`.
  4. `services/bao1x-hal-service/{Cargo.toml, src/main.rs, src/servers/i2c.rs, src/servers/bio.rs}`: restrict `_bao1x-i2c_` (`Transaction`/`UpdatePerclk`) to `caller_pid == Some(GLASS_ORDERER_PID)`, and restrict `ConfigureIox`/`SetGpioBank` (`PB11`/`PB12`), `ConfigureBio`, and `_BIO server_` resource claims (`InitCore`, `ClaimResources`, `ClaimDynamicPin`) on `board-dabao` to `PID <= GLASS_ORDERER_PID` with opt-in `insecure-open-i2c` negative control.
  *(Note: `loader/src/platform/bao1x/link.x` had 0 functional lines modified beyond Windows CRLF checkout normalization; upstream `a045c7855` already includes the PQ loader length change.)*

## 1. Silicon (`Baochip-1x` / `BAO1X2S4F-WB` / `Daric`)
- **CPU:** VexRiscv `RV32IMAC` + `Sv32` MMU + `Zkn(e/d)` @ `350 MHz` (`ACLK`).
- **BIO Coprocessor:** 4× `PicoRV32EMC` cores @ `700 MHz` (`FCLK`), 4 KiB IRAM each, 4× 32-bit 8-deep FIFOs.
- **Memory:** `4 MiB` on-chip RRAM, `2 MiB` on-chip SRAM, `256 KiB` I/O buffers (`IFRAM0`/`IFRAM1` 128 KiB each), `8 KiB` Always-On Backup RAM (`AORAM`) + 256-bit Backup Regs (`AOBUREG`).
  - `buram.rs` erratum: bytes `0x00..0x20` and `0x2000..0x2020` in backup RAM are not preserved across soft resets.
- **Crypto & Security Hardware Blocks (`SCE` @ `175 MHz`):** `PKE` (RSA, ECC, ECDSA, GCD, X25519), `ComboHash` (HMAC, SHA256, SHA512, SHA3, RIPEMD, Blake2, Blake3), `AES`, `TRNG`, Glitch Sense, Mesh, PV Sensor, WDT.

## 2. Dabao Board & Pins
- **USB:** USB-C (USB 2.0 HS device). With `usb-bao1x/generic-hid`: vendor-defined HID, **VID `1d50` / PID `6197`**, 64-byte reports (disables USB serial console; boot log moves to UART).
- **Emulator Transport (`dabao-emu`):** TCP `127.0.0.1:7600` (same frame format: `length (u32 BE) || type (u8) || CBOR`).
- **Reserved Pins (`README-baochip.md`):**
  - `PC13`: USB switch pin on Dabao (driven 0 then 1 by `boot1` before enumeration).
  - `PB14` (TX) / `PB13` (RX): Hardware UART @ `1,000,000` baud 8N1.
- **Buttons:** `PROG` (closest to USB-C) and `RESET`.

## 3. Boot & RRAM Layout (`libs/bao1x-api/src/offsets/`)
- `boot0`: `0x6000_0000` (immutable factory RoT; 4 Ed25519 keys: `bao1`, `bao2`, `beta`, `developer`).
- `boot1`: `0x6002_0000` (updatable, USB MSC `BAOCHIP` + serial console).
- `loader`/`baremetal`: `0x6006_0000`.
- `kernel`: `0x600A_0000` (minus `SIGBLOCK_LEN`).
- `apps` (`APP_RRAM_OFFSET` `0x30_0000`): `0x6030_0000` (`APP_RRAM_LEN = 0xD_A000 + SIGBLOCK_LEN`).
- **Warning:** Flashing any dev-signed image erases factory secrets and increments the `DEVELOPER_MODE` one-way counter. Run `audit` in `boot1` **first**.

## 4. One-Way Counters (`libs/bao1x-hal/src/acram.rs`, `libs/bao1x-api/src/offsets/common.rs`, `services/keystore/src/lib.rs`)
- **Addresses:** `ONEWAY_START = 0x603D_A000` (128 counters), `ONEWAY2_START = 0x603D_B000` (128 counters). Total `MAX_ONEWAY_COUNTERS = 256` (32 bytes per counter).
- **Limits:** `ONEWAY_MAX_VALUE = 10_000` (RRAM wear-out limit in `acram.rs:28`); `ONEWAY_MAX_DELTA = 512` per boot attempt.
- **System vs. App Slots:** Slots `0..127` are reserved for bootloader/Xous (`EARLY_BOOT_COUNT = 47`, `56..=64` anti-rollback). **`APP_OWC_BEGIN = 128`** — slots `128..255` are for user applications.
- **Xous User-Space API:** `keystore::Keystore::new(&xns)` exposes `inc_owc(offset)` and `get_owc(offset)` (enforces `offset >= APP_OWC_BEGIN` unless `owc-inc` feature is set).

## 5. Keystore, TRNG, I²C & Xous Target
- **Rust target:** `riscv32imac-unknown-xous-elf` (stable Rust, `libstd` supported).
- **Keystore IPC:** `keystore::Keystore::new(&xns)` -> `read_app_key(index)` / `write_app_key(index, &[u8; 32])`, `wrap_key` / `unwrap_key` (`AesKwp`), `is_developer()`, `get_dna()`.
  - Dabao BIO config uses app slots `0..123`; `dabao-app-eth-burner` uses slots `132..133`.
- **TRNG IPC:** `trng::Trng::new(&xns)` -> `get_u32()`, `get_u64()`, `fill_buf(&mut [u32])`, `get_health_tests()`.
- **I²C on Dabao (`libs/bao1x-hal/src/board/dabao.rs`):** `I2C_SCL_B[0] = PB11`, `I2C_SDA_B[0] = PB12` (`AF1`, `I2cChannel::Channel0`), accessible via `bao1x_hal::i2c::I2c::new()`.
- **Crypto Services (`services/aes`):** `aes` provides RISC-V `Zkn` / software AES-KWP; `PKE`/`ComboHash` (X25519, SHA-256, Ed25519, secp256k1) are not exposed as Xous user-space services — use reviewed pure-Rust constant-time crates (`sha2`, `x25519-dalek`, `chacha20poly1305`, `ed25519-dalek`, `k256`) inside `ordererd`.
- **Xous IPC:** `Send` / `Scalar` (move), `Lend` / `BlockingScalar` (`&T`), `LendMut` / `BlockingScalar` (`&mut T`). Memory buffers must be 4 KiB page-aligned (`#[repr(C, align(4096))]`).
