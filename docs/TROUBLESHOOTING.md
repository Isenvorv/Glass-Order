# Troubleshooting (`docs/TROUBLESHOOTING.md`)

Glass Order brings up in stages: **environment → build → launcher → device → web UI → receipt**. Find the stage where you are stuck below; each item lists the cause and the fix that worked in a real end-to-end bring-up on Windows (Git Bash + PowerShell) and Linux.

## Before you flash anything

1. **“I want to run this on my Dabao board right now.”**
   - Cause: flashing a self-built image erases factory secrets and bumps the irreversible `DEVELOPER_MODE` counter.
   - Fix: run `glassctl --hid audit` first and save the output (`docs/setup.md` §2). The audit prints board type, boot partition, semver, serial, posture counters, and what `boot0`/`boot1`/`boot2` map to. Flash only after you have decided the board is yours as a developer device.

2. **“I can't tell whether this board is genuine silicon.”**
   - Cause: IRIS hardware attestation does not exist on Baochip-1x.
   - Fix: read `docs/SILICON.md`. No hardware accelerator is used (pure-Rust crypto), no boot measurement is hardware-attested, and the verifier prints `PLATFORM_POSTURE: UNMEASURED` until you anchor something yourself. Trust here is built by verification, not by attestation.

## Stage 1 — environment

3. **`cargo` / `rustc` / `git` / `node` / `python` missing.** (also reported by `scripts/check-env.sh`)
   - Cause: prerequisite not installed or not on `PATH`.
   - Fix: install Rust (`https://rustup.rs`), Node 22+, Python 3.10+, Foundry (`~/.foundry/bin` — add it to `PATH`), git. On Windows, prefer Git Bash (`C:\Program Files\Git\bin\bash.exe`) for `./play.sh`; PowerShell has `.\\play.ps1`.
   - Check: `./scripts/check-env.sh` (or `.\scripts\check-env.ps1`) must end with `RESULT: environment ready`.

4. **`python` works but `import cryptography` fails.**
   - Cause: named `python3` but it is the Microsoft Store stub, or no venv.
   - Fix: use `python` (not `python3`) or `verifier/python/.venv/bin/python`. The gates only accept a Python that imports `cryptography`.
   - Check: `python -c "import cryptography; print(cryptography.__version__)"` prints a version.

5. **`forge` / `anvil` / `cast` “not found”.** (only needed for `gates/g_E_forge.sh` and the slash demo)
   - Cause: Foundry installs into `~/.foundry/bin`, not on `PATH`.
   - Fix: add `~/.foundry/bin` to `PATH`. Both `check-env.sh`/`check-env.ps1` and `g_E_forge.sh` look there automatically.
   - Check: `forge --version` prints `forge 1.10.1`.

6. **No sibling `xous-core` checkout.** (needed for the hosted emulator, not for host tests)
   - Cause: `play.sh` expects `../xous-core` relative to this checkout.
   - Fix: `git clone https://github.com/betrusted-io/xous-core ../xous-core` then `bash patches/apply-patches.sh ../xous-core`. Override with `GLASS_XOUS_DIR=/path/to/xous-core` if it lives elsewhere.
   - Check: `./scripts/check-env.sh` reports `xous-core patches applied`.

7. **Linux: glassctl build fails with `libudev` / `pkg-config`.**
   - Cause: `glassctl` → `hidapi` probes `libudev.pc` at build time.
   - Fix: install `libudev-dev` and `pkg-config`.
   - Check: `pkg-config --exists libudev && echo ok`.

8. **Linux: `hidraw` devices missing for a physical board.**
   - Cause: the board's USB HID interface (`1d50:6197`) needs a udev rule to be usable without root.
   - Fix: add this rule and reload:
     ```
     SUBSYSTEM=="usb", ATTRS{idVendor}=="1d50", ATTRS{idProduct}=="6197", TAG+="uaccess"
     KERNEL=="hidraw*", ATTRS{idVendor}=="1d50", ATTRS{idProduct}=="6197", TAG+="uaccess"
     ```
   - Check: after reconnecting the board, `/dev/hidraw*` lists a device your user can read/write.

## Stage 2 — launcher

9. **`./play.sh` says “browser-only SIMULATED mode” or the emulator never answers PING.**
   - Cause A: no sibling `xous-core` (item 6).
   - Cause B: the emulator app paths were dropped (item 10).
   - Cause C: something else owns `127.0.0.1:7600`.
   - Fix A: clone + patch xous-core.
   - Fix B: item 10 below.
   - Fix C: change `GLASS_ADDR` (e.g. `GLASS_ADDR=127.0.0.1:7601 ./play.sh`) and retry; read `.tmp_play_state/emulator.log`.
   - Check: `play.sh` prints `PASS: device answered ping` and then `Enrolled device_id: ...`.

10. **Emulator log: “WARNING: Found duplicate package name … removing later instances …”, then nothing listens on the port.**
    - Explanation: `cargo xtask dabao-emu` takes the app binaries as arguments. Upstream xous-core parsed `name:path` by splitting on the *first* colon, so an absolute Windows path like `C:\...\hostlink.exe` became name `C` with path `\...\hostlink.exe`; two apps then shared the name `C` and `deduplicate_processes()` silently dropped the second one — hostlink vanished and nothing listened.
    - Fix A (use this): `play.sh` and `demo.sh` now compute sibling-relative app paths via `scripts/lib-paths.sh`, which work for any checkout name.
    - Fix B: apply `patches/apply-patches.sh` — it now also applies `patches/0002-xous-core-xtask-app-paths.patch`, which makes a Windows drive letter not parse as `name:path` and makes the duplicate warning actionable.
    - Regression test: `gates/g_emu_e2e.sh` phase 2 starts a second emulator with **absolute** app paths and fails if no device answers or if a duplicate package name is reported.
    - Check: after the fix, `dabao-emu .../ordererd.exe .../hostlink.exe` prints `hostlink listening on 127.0.0.1:7600`.

11. **Windows: “The term 'bash' is not recognized.”**
    - Cause: Git Bash is not on `PATH`.
    - Fix: use `.\play.ps1` (PowerShell twin of `play.sh`), call `C:\Program Files\Git\bin\bash.exe` explicitly, or add Git's `bin` to `PATH`. Bash is optional.
    - Check: `.\play.ps1` or `.\\play.sh` starts the bridge.

## Stage 3 — device & CLI

12. **`epoch close` fails with “minimum epoch window not elapsed (X ms < Y ms)”.**
    - Cause: the device refuses closes measured in *device-logical time*, not wall-clock time. `play.sh` sets `GLASS_ORDER_MIN_WINDOW_MS=500`, so the emulator's window is tiny; `demo.sh` uses `20000` ms and sleeps for it.
    - Fix: wait for `GLASS_ORDER_MIN_WINDOW_MS` device-logical ms before closing, or set a smaller value when starting the emulator.
    - Check: `glassctl epoch close` returns `[ok] closed epoch 1 …`.

13. **After restarting with a restored state directory, the device reports `SafeReadOnly`.**
    - Cause: the persistent one-way epoch counter (OWC) and the journal disagree — this is the *rollback defence failing closed*, not a bug. It protects against an operator restoring a pre-close snapshot.
    - Fix: use a fresh state directory for a rehearsal; on a physical board never reset and never reuse rolled-back state.
    - Check: the emulator gate exercises this deliberately (`scripts/demo.sh` restores `preclose_state` and asserts `SafeReadOnly`).

14. **`gates/g_emu_e2e.sh` reports “no sibling xous-core”.**
    - Cause: item 6.
    - Fix: clone + patch; or run everything except `g_emu` (`bash scripts/gates.sh --soft` lists skips cleanly).
    - Check: all non-emulator gates PASS/SKIP.

## Stage 4 — web UI & bridge

15. **`curl` to the bridge returns 403.**
    - Cause: missing `Origin: http://127.0.0.1:<port>` header, or a Cookie instead of a bearer token, or the token in the query string.
    - Fix: POSTs require `Origin` matching the bridge port (`Origin: null` and foreign origins are rejected) plus `Authorization: Bearer <token>` or `X-Glass-Token: <token>`; `?token=` is rejected for every `/api/*` method.
    - Fix: read `docs/bridge-api.md` for exact working `curl` lines.
    - Check: `curl -s -i -X POST http://127.0.0.1:8787/api/probe/live-trap -H "Origin: http://127.0.0.1:8787" -H "Authorization: Bearer $TOKEN"` returns `200 OK` with JSON.

16. **Foundry `slashForBeaconFraud`/`slashForReorder` reverts.**
    - Cause: contract preconditions were not met (`EPOCH_NOT_ANCHORED`, `UNENROLLED_DEVICE`, `ZERO_BOND`, `BEACON_MATCHES_COMMIT`, etc.). These rejections are intentional — they prove the contract enforces its own preconditions rather than trusting the bridge.
    - Fix: satisfy the precondition first (device enrolled on-chain, epoch anchored, non-zero bond for stake, both tx ids executed under the beacon order for reorder).
    - Check: `docs/setup.md` §7 lists every precondition.

## Stage 5 — hardware

17. **OLED panel shows nothing / garbage.**
    - Cause: the panel is an *optional* external part (buttons, LED, maybe a 4-pin OLED only — nothing else is required). Wiring: I2C0 = PB11 (SCL) / PB12 (SDA), 400 kHz, address `0x3C` (some modules `0x3D`), 3.3 V only, external pull-ups recommended, verify pin order with a multimeter. The HAL ACL restricts I2C to PID 8 (`GLASS_ORDERER_PID`) — PID 9 (`hostlink`) is denied by design.
    - Fix: check `hardware/oled-wiring.md`; run `cargo run -p bio-frontpanel --features std --example oled_preview` to see every page as ASCII art with no hardware; confirm the I2C service sees PID 8 in `xous-core/services/bao1x-hal-service/src/servers/i2c.rs`.
    - Check: the preview renders 8 non-blank frames; physical glass remains `NOT-RUN` until a board is plugged in (`docs/SILICON.md`).

18. **`glassctl --hid probe-isolation` says keystore/I²C access was not denied.**
    - Cause: running an emulator run (whose ACLs emulate denial) against physical expectations, or a board build with `--feature keystore/insecure-open-appkeys`.
    - Fix: emulator denial is `EMU-TESTED`; silicon denial requires an actual board run and stays `NOT-RUN` until then. Never run real epochs on insecure builds.
    - Check: `gates/g_T5_oled.sh` control verifies insecure open features are opt-in only.

## Stage 6 — trust labels

19. **“Is this BOARD-TESTED or just claimed?”**
    - Fix: `docs/VERIFICATION-STATUS.md` lists every claim with command, observed result, environment (`BOARD-TESTED` / `XOUS-HOSTED` / `HOST-TESTED` / `NOT-RUN` / …), and reproduction commands. `docs/SILICON.md` gives the block-by-block surface. Nothing here asks you to trust the operator: both independent verifiers state exactly what they do not prove.

Where to go next: `docs/setup.md` (bring-up), `docs/bridge-api.md` (HTTP surface), `docs/VERIFICATION-STATUS.md` (claims matrix), `docs/SILICON.md` (hardware surface), `docs/BIO_WITNESS.md` (co-notary), `scripts/gates.sh` (machine-checkable reproduction).
