# Linux / CI Reproducible Build Guide (`docs/LINUX_BUILD.md`) — `T0.4`

> Status: **`NOT-RUN`** until a human triggers `.github/workflows/build-images.yml` (or builds on Ubuntu/WSL2/Docker) and records the CI run URL + `SHA256SUMS` against `images.csv`.

## 1. GitHub Actions CI Oracle

Workflow: [`.github/workflows/build-images.yml`](../.github/workflows/build-images.yml)

- Runner: `ubuntu-latest`
- Pinned Rust: `1.100.1` (`riscv32imac-unknown-none-elf`, `riscv32imac-unknown-xous-elf`)
- Pinned `xous-core`: `d1d4b9bca6300468f9c1392ec8696820c2778da8` + `patches/apply-patches.sh`
- Determinism: `SOURCE_DATE_EPOCH=1700000000`, two clean builds (`out_a` vs `out_b`) compared via `cmp -s`.

After running on GitHub Actions, paste the workflow run URL and downloaded `SHA256SUMS`, then diff against `images.csv` (`CI-LINUX` vs `WIN-LOCAL`). A build is labeled **`reproducible`** only when two independent machines match bit-for-bit.

## 2. Local WSL2 / Docker Ubuntu Alternative

```bash
export SOURCE_DATE_EPOCH=1700000000
git clone https://github.com/betrusted-io/xous-core.git
git -C xous-core checkout d1d4b9bca6300468f9c1392ec8696820c2778da8
bash glass-order/patches/apply-patches.sh xous-core

cd glass-order/firmware
cargo build --release --target riscv32imac-unknown-xous-elf

cd ../../xous-core
cargo xtask dabao \
  ../glass-order/firmware/target/riscv32imac-unknown-xous-elf/release/ordererd \
  ../glass-order/firmware/target/riscv32imac-unknown-xous-elf/release/hostlink \
  --feature usb-bao1x/generic-hid

sha256sum target/riscv32imac-unknown-xous-elf/release/{loader,xous,apps}.uf2
```
