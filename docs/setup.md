# Dabao & Emulator Setup (`docs/setup.md`)

> Starting out? `./play.sh` (or `.\play.ps1` on Windows) does steps 1-4 below in one command, and
> `./scripts/check-env.sh` reports what is missing. If something goes wrong, see
> `docs/TROUBLESHOOTING.md`. The local bridge's HTTP surface is documented in `docs/bridge-api.md`.

## 0. Reproducible bootstrap (recommended for a fresh machine)

`scripts/bootstrap.sh` sets up the two things every build needs and that are easiest to get wrong:

1. the Rust toolchain check (including the `riscv32imac-unknown-xous-elf` target), and
2. the **pinned sibling `xous-core` checkout** at `d1d4b9bca` with `patches/` applied idempotently.

```bash
./scripts/bootstrap.sh              # uses ../xous-core by default
./scripts/bootstrap.sh /path/to/xous-core
```

It never edits this repository, refuses to switch revisions of a dirty checkout, and prints the
optional tools (Python, Node, Foundry) that are missing. Windows users can run it from Git Bash.

## 1. Prerequisites
- Rust via `rustup` (`rustup update`), Python 3.10+, Foundry (`forge` / `anvil` / `cast`), Node 22+
  - Foundry installs into `~/.foundry/bin`, which is often **not** on `PATH`; add it if `forge`
    reports "not found" (the gates and `check-env` look there automatically).
  - Windows: either Git Bash (`play.sh`) or PowerShell (`play.ps1`) — bash is optional.
- Side-by-side workspace layout (both directories may be named anything; the scripts compute the
  relative paths, and `GLASS_XOUS_DIR` overrides the sibling lookup):
  ```text
  dabao-chip/
  ├── xous-core/          # pinned checkout, patches applied
  └── <this checkout>/    # e.g. glass-order/, crossbar/
  ```

## 2. First-Time Board Check (`audit` BEFORE flashing!)
> **WARNING:** Flashing any self-built (developer-key-signed) `.uf2` image permanently erases factory secrets and increments the `DEVELOPER_MODE` one-way counter. Run `audit` in `boot1` first and save the output.

**If the board is new to you**, connect it, and read the boot ROM/recovery console before writing anything:

```bash
glassctl --hid audit > board-audit.txt    # board type, boot partitions, semver, serial, posture counters
```

Keep that file: it is the only record of the factory state. Once a developer image has been flashed the
`DEVELOPER MODE` counter cannot be rewound, so the warning is not a formality.

**Flashing a build you just made** (the board must be in UF2 mode: a `BAOCHIP` drive appears and the USB
device shows `1d50:6196`):

1. Put the board in UF2 mode (reset it while holding the button, or use `bao1x-boot` if the loader is
   already running). `F:\` (or `/media/<user>/BAOCHIP`) must be empty except `System Volume Information`.
2. Copy the three images **in this order**, waiting for the drive to disappear and come back between them —
   the bootloader consumes each file, flashes it, and reboots:

   ```powershell
   Copy-Item <build>\loader.uf2 F:\ ;  # wait for F:\ to return
   Copy-Item <build>\xous.uf2   F:\ ;  # wait for F:\ to return
   Copy-Item <build>\apps.uf2   F:\    # board reboots into Xous
   ```

3. After the last reboot the board enumerates as `1d50:6197` and the runtime console is
   `COM3` (Linux: `/dev/ttyACM0`) at **1 Mbaud**. `glassctl --hid ping` must answer before anything else:

   ```bash
   glassctl --hid ping
   glassctl --hid status        # confirms epoch counter + state after the flash
   ```

4. **Every close burns one epoch of the hardware one-way counter** (`OWC 128`, `Epoch` mode, never
   resets). Budget epochs, not flashes: provision once, run the shortest epoch that proves the point.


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
# Easiest: ./play.sh starts this for you, waits for PING, then provisions + enrolls.
# Manually, from inside the xous-core checkout (the app paths are relative to it, so
# they work whatever this checkout is called):
cd ../xous-core
cargo xtask dabao-emu "../<this-checkout>/firmware/target/release/ordererd" \
                     "../<this-checkout>/firmware/target/release/hostlink"
# Emulated device listens on TCP 127.0.0.1:7600 (override with GLASS_ORDER_EMU_ADDR)
glassctl provision
glassctl enroll --expect "<word1> ... <word8>"
```
Absolute app paths are also fine once `patches/0002-xous-core-xtask-app-paths.patch` is applied;
without it, an absolute Windows path is parsed as `name:path` and the second app can be dropped
silently (`docs/TROUBLESHOOTING.md`).

## 5. Applying Patches & Building Dabao Images
```bash
REPO="$(git rev-parse --show-toplevel)"
bash patches/apply-patches.sh ../xous-core      # applies 0001 and 0002, reports what is missing
cd firmware
cargo build --release --target riscv32imac-unknown-xous-elf
cd ../../xous-core
cargo xtask dabao "$REPO/firmware/target/riscv32imac-unknown-xous-elf/release/ordererd" \
                  "$REPO/firmware/target/riscv32imac-unknown-xous-elf/release/hostlink" \
                  --feature usb-bao1x/generic-hid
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

## 7. On-Chain Slashing Demo (`GlassLog.sol`, Anvil + `cast`)

The web UI shows **Slash Bond On-Chain (Anvil)** in Mallory's Counter once the verifier catches
`REORDERING` (or `OMISSION`). It is backed by `POST /api/slash`, which runs `cast` with an argv array
(**never a shell**) after validating every value as hex or decimal; `GLASS_ANVIL_RPC` must be a plain
http(s) URL. `POST` routes require an `Origin` header matching the bridge port, plus the bearer token.

| Variable | Meaning | Default |
| --- | --- | --- |
| `GLASS_LOG_ADDR` | deployed `GlassLog.sol` address (required, 20 bytes hex) | - |
| `GLASS_ANVIL_RPC` | JSON-RPC endpoint | `http://127.0.0.1:8545` |
| `GLASS_ANVIL_KEY` | signing key for the demo transaction | well-known public Anvil account #0 |
| `GLASS_CAST_BIN` | path to `cast` | `~/.foundry/bin/cast(.exe)`, else `cast` on `PATH` |

Contract preconditions (the call reverts otherwise, and `_paySlash` requires a non-zero bond):

1. `stakeSequencerBond(bytes32 deviceId)` - device must be enrolled; `msg.value > 0` (`ZERO_BOND`).
2. `slashForBeaconFraud(bytes32 deviceId, uint64 epoch)` - needs `anchoredBeaconCommit` **and**
   `anchoredCloseHash`, and a revealed beacon with `sha256("GO-BEACON-v2" || revealed)` not matching
   the commitment (`EPOCH_NOT_ANCHORED`, `BEACON_MATCHES_COMMIT`).
3. `slashForReorder(bytes32 deviceId, uint64 epoch, bytes32 txIdA, bytes32 txIdB)` - needs
   `anchoredCloseHash`, both tx ids in `executedPos` (`TX_NOT_EXECUTED`), `txIdA` canonically before
   `txIdB` under `sha256("GO-ORD-v2" || beacon || txId)`, and `posA > posB`
   (`NO_REORDER_CONTRADICTION`).

```bash
anvil &
forge create contracts/src/GlassLog.sol --rpc-url http://127.0.0.1:8545 \
  --private-key "$GLASS_ANVIL_KEY" --broadcast        # then export the printed address
export GLASS_LOG_ADDR=0x...
glassctl --hid --state-dir .glassctl serve --port 8787 --web-dir web
# From the UI, or directly against the bridge (Origin + bearer are mandatory for POST):
curl -s -X POST http://127.0.0.1:8787/api/slash \
  -H "Authorization: Bearer $TOKEN" -H "Origin: http://127.0.0.1:8787" \
  -H 'Content-Type: application/json' \
  -d "{\"kind\":\"reorder\",\"device_id\":\"$DEVICE_ID\",\"epoch\":$EPOCH,\"tx_id_a\":\"$TX_A\",\"tx_id_b\":\"$TX_B\"}"
```

`kind` accepts `stake`, `beacon` or `reorder`. If `GLASS_LOG_ADDR` is unset the endpoint fails closed
with `503` and a hint instead of guessing a contract.

**Resolve a scanned OLED locator.** `GET /api/receipt/lookup?epoch=N&seq=K` maps a
`GO1C:<epoch>:<seq>:<tx12>:<root12>` locator back to the accepted intent, re-verifies the receipt
signature against the enrolled device key, and returns the signed receipt plus its portable `GO1.`
token (the same token `verifier/js/receipt.html` verifies offline).

