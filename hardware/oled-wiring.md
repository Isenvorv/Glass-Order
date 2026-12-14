# Optional 4-Pin 1.3" SH1106 I²C OLED Wiring Notes (`hardware/oled-wiring.md`)

> Strictly optional. The core product works completely over USB without external hardware. Do NOT connect before hardware pin checks pass.

## 1. Electrical & Pinout Safety
- **Power OFF first:** Unplug USB-C and confirm all rails are unpowered before touching headers or jumper wires.
- **Target module:** 4-pin 1.3" 128×64 **SH1106** I²C OLED (`VCC`, `GND`, `SCL`, `SDA`).
- **Multimeter check first:** Pinouts vary between SH1106 breakout vendors (`VCC/GND/SCL/SDA` vs `GND/VCC/SCL/SDA`). Verify `VCC` vs `GND` continuity and silk-screen labels with a multimeter before applying power.
- **Voltage:** Power at **3.3V only** (matches Dabao CMOS IO). Do NOT guess `SCL`/`SDA` or I²C address (`0x3C` vs `0x3D`) — check `baochip/dabao` schematics (`PB11`/`PB12` I²C channel 0) and confirm address with `i2cdetect`.

## 2. SH1106 Protocol Differences vs SSD1306 (`firmware/bio-frontpanel/src/oled_sh1106.rs`)
- **Addressing:** SH1106 supports **page addressing mode only** (`0xB0 | page`, `0..7` for `128×64`, ~`8 rows × 21 cols` with a `5×7` bitmap font).
- **Column offset:** Panel RAM is `132` columns wide centered on `128` pixels -> `+2` column offset (`0x02` low nibble, `0x10` high nibble per page).
- **DC-DC charge pump:** Verify your specific breakout datasheet for the charge-pump enable sequence (commonly `0xAD 0x8B`; verify before permanently powering).

## 3. Five Display Pages (`Host-Rendered` Goldens in `evidence/oled-goldens/*.txt`)
1. **First Contact (`screen_1_first_contact`):** 8-word BIP-39 fingerprint in 4 rows + `"compare w/ your screen"`.
2. **Book (`screen_2_book`):** Epoch number, accepted note count, pixel progress bar (`n / 64`), and short rolling root (`root xxxx..yyyy`).
3. **Sealed (`screen_3_sealed`):** Large (`2x`) **4-word close code** derived deterministically from `close_hash` (`glass_proto::digest::close_code_words`).
4. **Dice (`screen_4_dice`):** Revealed beacon hex + `"ORDER FIXED"` after `CLOSE_EPOCH` (never before close).
5. **Refused (`screen_5_refused`):** Inverted framebuffer showing refusal / `SAFE_READ_ONLY` reason (`ROLLBACK`, `EARLY_CLOSE`, `CAPACITY`, etc.).

## 4. Display Trust Boundary
- Displays **public state only** (`beacon` hidden until after close, zero keys/plaintexts passed to OLED/BIO).
- Display I²C failures never block intent acceptance or close.
- **Not an out-of-band root of trust unless `hostlink` cannot draw on I²C:** `xous-core` patch (`patches/0001-xous-core-dabao.patch`) restricts `I2cOpcode::Transaction`/`UpdatePerclk` on `_bao1x-i2c_` to PID 8 (`ordererd`), verified by B2 Probe `C1`/`C2` (awaiting physical board execution).
- OLED status is informational only — always compare against verified signed `EpochOpen`/`Receipt`/`EpochClose` statements.
