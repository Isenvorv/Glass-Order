# Enrollment & Identity Binding (`ENROLLMENT.md`)

If the host intercepts USB traffic on first connection (`glassctl enroll` without `--expect`), trust-on-first-use (TOFU) lets a hostile host swap in an attacker-controlled device key. All verifiers would validate signatures against the substituted key.

To bind identity out-of-band:

1. **Device emits an 8-word BIP-39 fingerprint (`88` bits):** `ordererd` computes 8 words (11 bits each from `device_id[0..11]`) using the 2048-word BIP-39 English list and logs `DEVICE_FINGERPRINT [w1 w2 w3 w4 w5 w6 w7 w8]` on startup.
2. **Read the fingerprint on an independent channel:** Confirm the 8 words on an **attached physical 1.3" SH1106 OLED** (First-Contact screen) or a **second computer's UART terminal** (`1,000,000` baud) — a serial console running through the same untrusted host shares that host's trust boundary.
3. **Pin explicitly at enrollment:**
   ```bash
   glassctl enroll --expect "w1 w2 w3 w4 w5 w6 w7 w8"
   ```
   `glassctl` refuses (`DEVICE_NOT_ENROLLED`) if the 8 words do not match.
4. **Enforce at verification:** Pass `--expect-device-id <hex>` (or `--device-id <hex>` in `--rpc` mode) and `--expect-build-id <hex>` to `glass_verify.py` / `glassctl verify` / `glass_verify.mjs`. If omitted, verifiers emit explicit `UNCHECKED` warnings (`BUILD_UNKNOWN` fails closed when build pinning is active).

Any enrollment performed without physical screen or out-of-band console verification (including our initial `docs/board-run-*` serial-disabled TOFU run and `--expect` copied from the host's own console) **must be labeled `TOFU` / development enrollment** — never independently authenticated hardware identity.
