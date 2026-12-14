# Cryptographic Bill of Materials (`CRYPTO.md`)

## Suite 1 Algorithms & Standards (Classical — NOT Post-Quantum)

| Role | Algorithm | Standard / Domain | Implementation |
|---|---|---|---|
| **Hash & Transcript** | `SHA-256` | FIPS 180-4 (`GO-DEVICE-v1`, `GO-BEACON-v2`, `GO-LEAF-v1`, `GO-ROOT-v1`, `GO-ORD-v2`, `GO-ORDER-v2`, `GO-RULE-v1`, `GO-JREC-v2`) | Rust `sha2 0.10.9` / Python `hashlib` / WebCrypto `SHA-256` |
| **Key Derivation** | `HKDF-SHA256` | RFC 5869 (`GO-CELL-REQ-v1`) | Rust `hkdf 0.12.4` |
| **Key Agreement** | `X25519` | RFC 7748 | Rust `x25519-dalek 2.0.1` |
| **Cell AEAD** | `XChaCha20-Poly1305` | IETF draft / RFC 8439 + 24-byte nonce | Rust `chacha20poly1305 0.10.1` |
| **Signatures** | `Ed25519` (`verify_strict`) | RFC 8032 + cofactor/8-torsion + `S < L` + canonical `y < 2^255-19` | Rust `ed25519-dalek 2.2.0` / Python `cryptography 51.0.1` / WebCrypto `Ed25519` |
| **Receipt QR Encoding** | Compact binary + `base64url` | `259 B` `Receipt` + `64 B` `sig` (`323 B` -> `431` chars, `81x81` modules) | Rust `qrcode 0.14.1` / JS `TextEncoder` + `atob` |
| **Transport Framing** | Deterministic CBOR (hostlink IPC only) | RFC 8949 (signed statements are fixed-offset binary, zero CBOR) | Rust `ciborium 0.2.2` |
| **Build & Boot Digests** | `build_id` + `boot_report_hash` | LF-normalized compile-time source SHA-256 (`build.rs`), all-zero `UNMEASURED_BOOT_REPORT_HASH` (`0x00*32`) | `glass_proto::BUILD_ID` / `glassctl verify` (`BUILD_UNKNOWN`) |

## Xous-Core Patched Crypto Implementation Note (B10)

Inspection of the checked-out Cargo patches (`sha2-v0.10.8-xous` and `curve25519-dalek`) confirms **no hardware bao1x `ComboHash` / `PKE` feature flags are enabled or compiled into `ordererd`**. Hashing and Ed25519 signing/verification inside Xous user space run in pure-Rust software (`sha2` compression + `fiat` curve arithmetic). Use `glassctl bench` to invoke `OrdererRequest::BenchCrypto` (`1,000` SHA-256 + `100` Ed25519 signatures) on host emulator or target hardware (`ticktimer`), rather than claiming hardware acceleration by default.

## Fuzz & Mutation Testing (B14)

- Fast workspace run: `proptest` (`1.12.0`) `10,000` mutated frames across fixed-binary decoders (`crates/glass-proto/tests/proptest_mutations.rs`).
- Full stress run (`reproduce.sh` / `--ignored --release`): `1,000,000` randomized mutation cases across `Intent`, `EpochOpen`, `Receipt`, `EpochClose`, cell headers, `GO1.` tokens, and `open_cell`.
