"""Independent Python verifier for Glass Order v0.2 evidence bundles and GlassLog RPC.

Imports zero firmware/Rust code and zero CBOR libraries. All signed protocol
statements are encoded strictly according to the fixed-offset binary specification
in `docs/protocol-v1.md`.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import struct
import sys
import urllib.request
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

PROTOCOL_VERSION = 2
SUITE_ID = 1
ACTION_POST_MESSAGE = 1
MAX_MESSAGE_SIZE = 64
MAX_INTENTS_PER_EPOCH = 64
PLAINTEXT_INTENT_SIZE = 256
SIGNED_BODY_LEN = 192
COMPACT_RECEIPT_LEN = 259 + 64  # 323 bytes (~431 base64url chars)
RECEIPT_TOKEN_LEN = 259 + 64 + 32 + 32  # 387 bytes (GO1. + 516 base64url chars)

SUITES: dict[int, dict[str, Any]] = {
    1: {"name": "classical-v1", "sig": "ed25519_strict", "pq": False},
}

# Ed25519 group order L and field prime P = 2^255 - 19 (RFC 8032 / curve25519-dalek).
ED25519_L = (1 << 252) + 27742317777372353535851937790883648493
ED25519_P = (1 << 255) - 19

# Complete Curve25519 8-torsion subgroup E[8] + non-canonical x=0 sign-bit encodings (F12).
SMALL_ORDER_POINTS = {
    bytes.fromhex("0000000000000000000000000000000000000000000000000000000000000000"),
    bytes.fromhex("0000000000000000000000000000000000000000000000000000000000000080"),
    bytes.fromhex("0100000000000000000000000000000000000000000000000000000000000000"),
    bytes.fromhex("0100000000000000000000000000000000000000000000000000000000000080"),
    bytes.fromhex("26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05"),
    bytes.fromhex("26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85"),
    bytes.fromhex("c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a"),
    bytes.fromhex("c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa"),
    bytes.fromhex("ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
    bytes.fromhex("ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"),
}

COUNTER_MODE_MAP = {
    "Strict": 1,
    "Epoch": 2,
    "DevelopmentSimulated": 3,
}
COUNTER_MODE_REV = {v: k for k, v in COUNTER_MODE_MAP.items()}

EPOCH_STATE_MAP = {
    "Uninitialized": 0,
    "Idle": 1,
    "Open": 2,
    "Sealing": 3,
    "Closed": 4,
    "Full": 5,
    "SafeReadOnly": 6,
}

TOPIC_DEVICE_ENROLLED = "0xd198710b3879559f028d62e6119bd2758ebd0de4c6591d90ba504c62a8af36c0"
TOPIC_CLOSE_POSTED = "0xc2505b9ea9b0aef8518823bf46c332768b8a8f827caecd04b6247b856f5b7987"
TOPIC_CLOSE_DATA = "0x2d9517ff7296ab392e3c59397e61c8b129983da9bc0e6731ea2ec7a3248ca982"
TOPIC_ORDERED_LIST = "0x71db52ba0d0ed81ca4374af2c9c2259692e3cd99e703cfb8fb40711b7420d557"
TOPIC_EXECUTED = "0xaaa4ea375dd6ddf426bc3088b37d23f5eec15f9537a8320e66f15469e6b52b01"

VALIDITY_RULE_V2 = (
    b"GO-VALIDITY-v2:suite=1;canonical=fixed256;epoch=open;action=POST_MESSAGE(1);"
    b"sig=ed25519_strict;nonce=unique_in_epoch;payload<=64;zero_pad=true;dedup=tx_id_body;cap=64"
)
ORDERING_RULE_V2 = (
    b"GO-ORDERING-v2:suite=1;sort_by(sha256('GO-ORD-v2'||beacon||tx_id),tx_id);"
    b"committed_in_open;revealed_in_close;min_window"
)

_BIP39_CACHE: list[str] | None = None


def load_bip39_words() -> list[str]:
    global _BIP39_CACHE
    if _BIP39_CACHE is None:
        p = Path(__file__).resolve().parent.parent / "bip39_en.json"
        _BIP39_CACHE = json.loads(p.read_text(encoding="utf-8"))
        assert len(_BIP39_CACHE) == 2048
    return _BIP39_CACHE


def fingerprint_words(dev_id: bytes) -> list[str]:
    """8-word BIP39-en fingerprint (8 x 11 = 88 bits from `device_id[0..11]`, F9)."""
    words = load_bip39_words()
    out: list[str] = []
    for w_idx in range(8):
        idx = 0
        for b in range(11):
            bit_pos = w_idx * 11 + b
            bit = (dev_id[bit_pos >> 3] >> (7 - (bit_pos & 7))) & 1
            idx = (idx << 1) | bit
        out.append(words[idx])
    return out


def sha256_tagged(tag: bytes, *parts: bytes) -> bytes:
    h = hashlib.sha256()
    h.update(tag)
    for p in parts:
        h.update(p)
    return h.digest()


def check_suite(
    sid: int,
    dev_id: str,
    witness: dict[str, Any] | None = None,
    suites: dict[int, dict[str, Any]] | None = None,
) -> str | None:
    reg = SUITES if suites is None else suites
    if sid not in reg:
        return "UNSUPPORTED_SUITE"
    w_suites = (witness or {}).get("suites", {})
    if sid < int(w_suites.get(dev_id, 0)):
        return "SUITE_DOWNGRADE"
    return None


def _as_bytes(v: Any, expected_len: int | None = None) -> bytes:
    if isinstance(v, str):
        raw = bytes.fromhex(v.removeprefix("0x"))
    elif isinstance(v, list):
        raw = bytes(v)
    else:
        raise TypeError(f"expected hex str or byte list, got {type(v)}")
    if expected_len is not None and len(raw) != expected_len:
        raise ValueError(f"expected {expected_len} bytes, got {len(raw)}")
    return raw


def encode_epoch_open_fixed(b: dict[str, Any]) -> bytes:
    out = bytearray()
    out.append(int(b["protocol_version"]))
    out.append(int(b["suite_id"]))
    out.extend(_as_bytes(b["device_id"], 32))
    out.extend(struct.pack(">Q", int(b["epoch"])))
    out.extend(_as_bytes(b["previous_close_hash"], 32))
    out.extend(struct.pack(">Q", int(b["opening_counter_value"])))
    out.append(COUNTER_MODE_MAP[b["counter_mode"]])
    out.extend(struct.pack(">Q", int(b["opened_at_ms"])))
    out.extend(struct.pack(">Q", int(b["min_window_ms"])))
    out.extend(struct.pack(">Q", int(b["max_window_ms"])))
    out.extend(_as_bytes(b["beacon_commitment"], 32))
    out.extend(_as_bytes(b["validity_rule_hash"], 32))
    out.extend(_as_bytes(b["ordering_rule_hash"], 32))
    out.extend(_as_bytes(b["build_id"], 32))
    out.extend(_as_bytes(b["boot_report_hash"], 32))
    out.extend(_as_bytes(b["encryption_epoch_public_key"], 32))
    assert len(out) == 299
    return bytes(out)


def encode_receipt_fixed(b: dict[str, Any]) -> bytes:
    out = bytearray()
    out.append(int(b["protocol_version"]))
    out.append(int(b["suite_id"]))
    out.extend(_as_bytes(b["device_id"], 32))
    out.extend(struct.pack(">Q", int(b["epoch"])))
    out.extend(struct.pack(">Q", int(b["sequence"])))
    out.extend(_as_bytes(b["tx_id"], 32))
    out.extend(_as_bytes(b["cell_hash"], 32))
    out.extend(struct.pack(">Q", int(b["accepted_count"])))
    out.extend(_as_bytes(b["transcript_root"], 32))
    out.extend(struct.pack(">Q", int(b["counter_value"])))
    out.append(COUNTER_MODE_MAP[b["counter_mode"]])
    out.extend(_as_bytes(b["validity_rule_hash"], 32))
    out.extend(_as_bytes(b["ordering_rule_hash"], 32))
    out.extend(_as_bytes(b["build_id"], 32))
    assert len(out) == 259
    return bytes(out)


def decode_compact_receipt_b64url(b64_str: str) -> dict[str, Any]:
    s = b64_str.strip()
    if s.startswith("GO1."):
        s = s[4:]
    pad = "=" * ((4 - len(s) % 4) % 4)
    raw = base64.urlsafe_b64decode(s + pad)
    if len(raw) not in (COMPACT_RECEIPT_LEN, RECEIPT_TOKEN_LEN):
        raise ValueError(f"receipt token must be 323 or 387 bytes, got {len(raw)}")
    b = raw[:259]
    sig = raw[259:323]
    cmode = COUNTER_MODE_REV.get(b[162])
    if cmode is None:
        raise ValueError(f"invalid counter_mode {b[162]}")
    body = {
        "protocol_version": b[0],
        "suite_id": b[1],
        "device_id": b[2:34].hex(),
        "epoch": struct.unpack(">Q", b[34:42])[0],
        "sequence": struct.unpack(">Q", b[42:50])[0],
        "tx_id": b[50:82].hex(),
        "cell_hash": b[82:114].hex(),
        "accepted_count": struct.unpack(">Q", b[114:122])[0],
        "transcript_root": b[122:154].hex(),
        "counter_value": struct.unpack(">Q", b[154:162])[0],
        "counter_mode": cmode,
        "validity_rule_hash": b[163:195].hex(),
        "ordering_rule_hash": b[195:227].hex(),
        "build_id": b[227:259].hex(),
    }
    out: dict[str, Any] = {"body": body, "signature": sig.hex()}
    if len(raw) == RECEIPT_TOKEN_LEN:
        out["signing_public_key"] = raw[323:355].hex()
        out["encryption_public_key"] = raw[355:387].hex()
    return out


def encode_epoch_close_fixed(b: dict[str, Any]) -> bytes:
    out = bytearray()
    out.append(int(b["protocol_version"]))
    out.append(int(b["suite_id"]))
    out.extend(_as_bytes(b["device_id"], 32))
    out.extend(struct.pack(">Q", int(b["epoch"])))
    out.extend(_as_bytes(b["previous_close_hash"], 32))
    out.extend(struct.pack(">Q", int(b["opening_counter_value"])))
    out.extend(struct.pack(">Q", int(b["closing_counter_value"])))
    out.append(COUNTER_MODE_MAP[b["counter_mode"]])
    out.extend(struct.pack(">Q", int(b["closed_at_ms"])))
    out.extend(_as_bytes(b["beacon"], 32))
    out.extend(struct.pack(">Q", int(b["accepted_count"])))
    out.extend(_as_bytes(b["final_transcript_root"], 32))
    out.extend(_as_bytes(b["ordered_list_hash"], 32))
    out.extend(_as_bytes(b["validity_rule_hash"], 32))
    out.extend(_as_bytes(b["ordering_rule_hash"], 32))
    out.extend(_as_bytes(b["build_id"], 32))
    assert len(out) == 299
    return bytes(out)


def decode_epoch_close_fixed(raw: bytes) -> dict[str, Any]:
    if len(raw) != 299:
        raise ValueError(f"EpochClose must be 299 bytes, got {len(raw)}")
    cmode = COUNTER_MODE_REV.get(raw[90])
    if cmode is None:
        raise ValueError(f"invalid counter_mode {raw[90]}")
    return {
        "protocol_version": raw[0],
        "suite_id": raw[1],
        "device_id": raw[2:34].hex(),
        "epoch": struct.unpack(">Q", raw[34:42])[0],
        "previous_close_hash": raw[42:74].hex(),
        "opening_counter_value": struct.unpack(">Q", raw[74:82])[0],
        "closing_counter_value": struct.unpack(">Q", raw[82:90])[0],
        "counter_mode": cmode,
        "closed_at_ms": struct.unpack(">Q", raw[91:99])[0],
        "beacon": raw[99:131].hex(),
        "accepted_count": struct.unpack(">Q", raw[131:139])[0],
        "final_transcript_root": raw[139:171].hex(),
        "ordered_list_hash": raw[171:203].hex(),
        "validity_rule_hash": raw[203:235].hex(),
        "ordering_rule_hash": raw[235:267].hex(),
        "build_id": raw[267:299].hex(),
    }


def encode_status_fixed(b: dict[str, Any]) -> bytes:
    out = bytearray()
    out.append(int(b.get("protocol_version", PROTOCOL_VERSION)))
    out.append(int(b.get("suite_id", SUITE_ID)))
    out.extend(_as_bytes(b["challenge_nonce"], 32))
    out.extend(_as_bytes(b["device_id"], 32))
    out.extend(struct.pack(">Q", int(b["epoch"])))
    out.append(EPOCH_STATE_MAP[b["state"]])
    out.append(1 if b["rollback_detected"] else 0)
    out.append(1 if b["provisioned"] else 0)
    out.extend(struct.pack(">Q", int(b["next_sequence"])))
    out.extend(struct.pack(">Q", int(b["accepted_count"])))
    out.extend(_as_bytes(b["transcript_root"], 32))
    out.extend(_as_bytes(b["previous_close_hash"], 32))
    out.extend(struct.pack(">Q", int(b["counter_value"])))
    out.append(COUNTER_MODE_MAP[b["counter_mode"]])
    out.extend(_as_bytes(b["beacon_commitment"], 32))
    out.extend(struct.pack(">Q", int(b["remaining_intent_capacity"])))
    out.extend(_as_bytes(b["validity_rule_hash"], 32))
    out.extend(_as_bytes(b["ordering_rule_hash"], 32))
    out.extend(_as_bytes(b["build_id"], 32))
    out.extend(_as_bytes(b["boot_report_hash"], 32))
    assert len(out) == 334
    return bytes(out)


def _is_canonical_y(point_bytes: bytes) -> bool:
    y = int.from_bytes(point_bytes, "little") & ((1 << 255) - 1)
    return y < ED25519_P


def verify_ed25519_strict(pubkey_bytes: bytes, message: bytes, sig_bytes: bytes) -> bool:
    if len(pubkey_bytes) != 32 or len(sig_bytes) != 64:
        return False
    r_bytes = sig_bytes[:32]
    if not _is_canonical_y(pubkey_bytes) or not _is_canonical_y(r_bytes):
        return False
    if pubkey_bytes in SMALL_ORDER_POINTS or r_bytes in SMALL_ORDER_POINTS:
        return False
    s_int = int.from_bytes(sig_bytes[32:64], "little")
    if s_int >= ED25519_L:
        return False
    try:
        vk = Ed25519PublicKey.from_public_bytes(pubkey_bytes)
        vk.verify(sig_bytes, message)
        return True
    except (InvalidSignature, ValueError):
        return False


def verify_statement(
    tag: bytes, encoder, signed: dict[str, Any], device_vk: bytes
) -> bool:
    try:
        raw = encoder(signed["body"])
        sig = _as_bytes(signed["signature"], 64)
        digest = sha256_tagged(tag, raw)
        return verify_ed25519_strict(device_vk, digest, sig)
    except (KeyError, TypeError, ValueError, AssertionError):
        return False


def decode_and_verify_intent(raw: bytes, expected_epoch: int) -> tuple[bool, str, bytes]:
    if len(raw) != PLAINTEXT_INTENT_SIZE:
        return False, f"bad length {len(raw)}", b""
    if raw[0] != PROTOCOL_VERSION:
        return False, f"bad version {raw[0]}", b""
    if raw[1] != ACTION_POST_MESSAGE:
        return False, f"bad action {raw[1]}", b""
    epoch = int.from_bytes(raw[2:10], "big")
    if epoch != expected_epoch:
        return False, f"epoch mismatch {epoch} != {expected_epoch}", b""
    sender_pk = raw[10:42]
    payload_len = raw[50]
    if payload_len > MAX_MESSAGE_SIZE:
        return False, f"payload_len {payload_len} > {MAX_MESSAGE_SIZE}", b""
    if any(b != 0 for b in raw[51 + payload_len : 115]) or any(b != 0 for b in raw[115:192]):
        return False, "non-zero padding", b""
    sig = raw[192:256]
    digest = sha256_tagged(b"GO-INTENT-SIG-v1", raw[:SIGNED_BODY_LEN])
    if not verify_ed25519_strict(sender_pk, digest, sig):
        return False, "invalid user Ed25519 strict signature", b""
    tx_dig = sha256_tagged(b"GO-TX-v1", raw[:SIGNED_BODY_LEN])
    tx_id = sha256_tagged(b"GO-TXID-v1", tx_dig)
    return True, "ok", tx_id


def _load_receipt_input(path: Path) -> dict[str, Any]:
    raw = path.read_text(encoding="utf-8").strip()
    if raw.startswith("{"):
        return json.loads(raw)
    return decode_compact_receipt_b64url(raw)


def _check_external_receipt(
    r_stmt: dict[str, Any],
    *,
    label: str,
    signing_pk: bytes,
    expected_dev_id: bytes,
    epoch: int,
    expected_v_rule: bytes,
    expected_o_rule: bytes,
    build_id_bytes: bytes,
    final_ordered_ids: list[str],
    seq_by_tx: dict[str, int],
    roots_by_seq: dict[int, bytes] | None,
    exec_ids: list[str] | None,
    suites: dict[int, dict[str, Any]],
    witness: dict[str, Any] | None,
) -> tuple[bool, int | None, list[str]]:
    lines: list[str] = []
    suite_err = check_suite(int(r_stmt["body"].get("suite_id", 0)), expected_dev_id.hex(), witness, suites)
    if suite_err is not None:
        return False, 3, [f"FAIL  {suite_err} in external receipt {label}"]

    sig_ok = verify_statement(b"GO-RECEIPT-v2", encode_receipt_fixed, r_stmt, signing_pk)
    rb = r_stmt["body"]
    tx_hex = rb["tx_id"]
    seq = int(rb["sequence"])
    meta_ok = (
        int(rb["protocol_version"]) == PROTOCOL_VERSION
        and _as_bytes(rb["device_id"]) == expected_dev_id
        and int(rb["epoch"]) == epoch
        and _as_bytes(rb["validity_rule_hash"]) == expected_v_rule
        and _as_bytes(rb["ordering_rule_hash"]) == expected_o_rule
        and _as_bytes(rb["build_id"]) == build_id_bytes
    )
    if roots_by_seq is not None and seq in roots_by_seq:
        meta_ok = meta_ok and (_as_bytes(rb["transcript_root"]) == roots_by_seq[seq])
    auth_ok = sig_ok and meta_ok
    lines.append(
        f"RECEIPT_AUTHENTIC ({label}): {'YES' if auth_ok else 'NO'} (acceptance seq {seq}, tx {tx_hex[:12]}...)"
    )

    in_close = tx_hex in final_ordered_ids
    if in_close:
        final_pos = final_ordered_ids.index(tx_hex) + 1
        acc_seq = seq_by_tx.get(tx_hex, seq)
        lines.append(
            f"INCLUDED_IN_FINAL_CLOSE ({label}): YES (acceptance seq {acc_seq}, final shuffled pos {final_pos})"
        )
    else:
        lines.append(f"FAIL  OMISSION_AT_CLOSE ({label}): authentic receipt for {tx_hex[:12]}... missing from signed close")
        lines.append(f"INCLUDED_IN_FINAL_CLOSE ({label}): NO")

    if exec_ids is None:
        lines.append(f"PRESENT_IN_EXECUTION ({label}): UNCHECKED (no executed block provided)")
        exec_ok = True
    else:
        in_exec = tx_hex in exec_ids
        exec_ok = in_exec
        lines.append(
            f"PRESENT_IN_EXECUTION ({label}): {'YES' if in_exec else 'NO'}"
        )
        if not in_exec and in_close:
            lines.append(f"FAIL  omission: held receipt {tx_hex[:12]}... excluded from execution")
    return (auth_ok and in_close and exec_ok), None, lines


MAX_BUNDLE_FILE_BYTES = 10 * 1024 * 1024


def _safe_read_json(path: Path, max_bytes: int = MAX_BUNDLE_FILE_BYTES) -> Any:
    st = path.stat()
    if st.st_size > max_bytes:
        raise ValueError(f"{path.name} exceeds {max_bytes} byte limit ({st.st_size} bytes)")
    with path.open("r", encoding="utf-8") as fh:
        raw = fh.read(max_bytes + 1)
    if len(raw.encode("utf-8")) > max_bytes:
        raise ValueError(f"{path.name} exceeds {max_bytes} byte limit")
    return json.loads(raw)


def verify_bundle(
    bundle_dir: Path,
    block_path: Path | None = None,
    *,
    expect_device_id: str | None = None,
    expect_build_id: str | None = None,
    prev_close_path: Path | None = None,
    witness_counter: int | None = None,
    witness_path: Path | None = None,
    update_witness: bool = False,
    my_receipt_paths: list[Path] | None = None,
    witness_receipts_dir: Path | None = None,
    suites: dict[int, dict[str, Any]] | None = None,
) -> tuple[int, list[str]]:
    """Verify a Glass Order v0.2 bundle. Returns `(exit_code, report_lines)`.
    Exit codes: 0 = PASS, 1 = FAIL/INCONCLUSIVE, 3 = UNSUPPORTED_SUITE or SUITE_DOWNGRADE.
    """
    try:
        return _verify_bundle_inner(
            bundle_dir,
            block_path,
            expect_device_id=expect_device_id,
            expect_build_id=expect_build_id,
            prev_close_path=prev_close_path,
            witness_counter=witness_counter,
            witness_path=witness_path,
            update_witness=update_witness,
            my_receipt_paths=my_receipt_paths,
            witness_receipts_dir=witness_receipts_dir,
            suites=suites,
        )
    except (OSError, ValueError, TypeError, KeyError, OverflowError, RecursionError, UnicodeError, AttributeError) as exc:
        return 1, [f"INCONCLUSIVE hostile/malformed bundle input ({type(exc).__name__}: {exc})"]


def _verify_bundle_inner(
    bundle_dir: Path,
    block_path: Path | None = None,
    *,
    expect_device_id: str | None = None,
    expect_build_id: str | None = None,
    prev_close_path: Path | None = None,
    witness_counter: int | None = None,
    witness_path: Path | None = None,
    update_witness: bool = False,
    my_receipt_paths: list[Path] | None = None,
    witness_receipts_dir: Path | None = None,
    suites: dict[int, dict[str, Any]] | None = None,
) -> tuple[int, list[str]]:
    report: list[str] = []
    ok = True
    active_suites = SUITES if suites is None else suites

    def pass_line(msg: str) -> None:
        report.append(f"PASS  {msg}")

    def fail_line(msg: str) -> None:
        nonlocal ok
        ok = False
        report.append(f"FAIL  {msg}")

    witness: dict[str, Any] = {"counters": {}, "suites": {}}
    if witness_path is not None and witness_path.exists():
        witness = json.loads(witness_path.read_text(encoding="utf-8"))

    dev_pk = _safe_read_json(bundle_dir / "device_public_key.json")
    if not isinstance(dev_pk, dict):
        raise TypeError("device_public_key.json must be a JSON object")
    dev_id_str = dev_pk["device_id"]
    signing_pk = bytes.fromhex(dev_pk["signing_public_key"])
    enc_pk = bytes.fromhex(dev_pk["encryption_public_key"])
    suite_id = int(dev_pk.get("suite_id", 0))

    suite_err = check_suite(suite_id, dev_id_str, witness, active_suites)
    if suite_err is not None:
        return 3, [f"FAIL  {suite_err}: device_public_key suite={suite_id}"]

    expected_dev_id = sha256_tagged(b"GO-DEVICE-v1", signing_pk, enc_pk, bytes([suite_id]))
    if expected_dev_id.hex() == dev_id_str:
        pass_line("device_id matches enrolled public keys")
    else:
        fail_line("device_id mismatch")

    exp_words = " ".join(fingerprint_words(expected_dev_id))
    if "fingerprint" in dev_pk and dev_pk["fingerprint"] != exp_words:
        fail_line(f"fingerprint mismatch: expected [{exp_words}], got [{dev_pk['fingerprint']}]")

    if expect_device_id is not None:
        if dev_id_str != expect_device_id:
            fail_line(f"DEVICE_NOT_ENROLLED: expected {expect_device_id}, got {dev_id_str}")
        else:
            pass_line(f"PINNED device_id matches [{exp_words}]")
    else:
        report.append("UNCHECKED device_id not pinned (pass --expect-device-id)")

    open_stmt = json.loads((bundle_dir / "epoch_open.json").read_text())
    o_body = open_stmt["body"]
    se_open = check_suite(int(o_body.get("suite_id", 0)), dev_id_str, witness, active_suites)
    if se_open is not None:
        return 3, [f"FAIL  {se_open}: epoch_open suite={o_body.get('suite_id')}"]

    if verify_statement(b"GO-OPEN-v2", encode_epoch_open_fixed, open_stmt, signing_pk):
        pass_line("epoch_open fixed-binary signature valid")
    else:
        fail_line("epoch_open signature INVALID")

    close_path = bundle_dir / "close.json"
    if not close_path.exists():
        op_epoch = int(o_body["epoch"])
        prev_hex = _as_bytes(o_body["previous_close_hash"], 32)
        if op_epoch > 1 and prev_hex != b"\x00" * 32 and prev_close_path is None:
            return 1, report + [
                f"FAIL  PREV_CLOSE_MISSING (unattributable: epoch {op_epoch} opens referencing close {prev_hex.hex()[:12]}... for epoch {op_epoch - 1}, which is missing or withheld)"
            ]
        return 1, report + [f"FAIL  INCOMPLETE / PREV_CLOSE_MISSING (unattributable): close.json missing for epoch {op_epoch}"]

    close_stmt = json.loads(close_path.read_text())
    c_body = close_stmt["body"]

    se = check_suite(int(close_stmt["body"].get("suite_id", 0)), dev_id_str, witness, active_suites)
    if se is not None:
        return 3, [f"FAIL  {se}: epoch_close suite={close_stmt['body'].get('suite_id')}"]

    status_path = bundle_dir / "status.json"
    if status_path.exists():
        st = json.loads(status_path.read_text())
        st_sid = int(st.get("body", {}).get("suite_id", SUITE_ID))
        se = check_suite(st_sid, dev_id_str, witness, active_suites)
        if se is not None:
            return 3, [f"FAIL  {se}: status suite={st_sid}"]
        if not verify_statement(b"GO-STATUS-v2", encode_status_fixed, st, signing_pk):
            fail_line("status.json signature INVALID")
        elif st.get("body", {}).get("rollback_detected") or st.get("body", {}).get("state") == "SafeReadOnly":
            fail_line("ROLLBACK: signed status.json reports SafeReadOnly / rollback_detected=true")

    if verify_statement(b"GO-CLOSE-v2", encode_epoch_close_fixed, close_stmt, signing_pk):
        pass_line("epoch_close fixed-binary signature valid")
    else:
        fail_line("epoch_close signature INVALID")

    epoch = int(c_body["epoch"])

    if (
        int(o_body["epoch"]) != epoch
        or int(o_body["protocol_version"]) != PROTOCOL_VERSION
        or int(c_body["protocol_version"]) != PROTOCOL_VERSION
        or int(o_body["suite_id"]) != suite_id
        or int(c_body["suite_id"]) != suite_id
        or _as_bytes(o_body["device_id"]) != expected_dev_id
        or _as_bytes(c_body["device_id"]) != expected_dev_id
        or _as_bytes(o_body["previous_close_hash"]) != _as_bytes(c_body["previous_close_hash"])
        or int(o_body["opening_counter_value"]) != int(c_body["opening_counter_value"])
        or o_body["counter_mode"] != c_body["counter_mode"]
        or _as_bytes(o_body["build_id"]) != _as_bytes(c_body["build_id"])
    ):
        fail_line("epoch_open / epoch_close metadata mismatch")

    expected_v_rule = sha256_tagged(b"GO-RULE-v1", VALIDITY_RULE_V2)
    expected_o_rule = sha256_tagged(b"GO-RULE-v1", ORDERING_RULE_V2)
    if (
        _as_bytes(o_body["validity_rule_hash"]) == expected_v_rule
        and _as_bytes(o_body["ordering_rule_hash"]) == expected_o_rule
        and _as_bytes(c_body["validity_rule_hash"]) == expected_v_rule
        and _as_bytes(c_body["ordering_rule_hash"]) == expected_o_rule
    ):
        pass_line("rule hashes match published v0.2 specification (suite=1 bound)")
    else:
        fail_line("rule hash mismatch")

    if expect_build_id is not None:
        exp_bid = _as_bytes(expect_build_id, 32)
        if _as_bytes(o_body["build_id"], 32) != exp_bid or _as_bytes(c_body["build_id"], 32) != exp_bid:
            fail_line(f"BUILD_UNKNOWN: build_id {_as_bytes(c_body['build_id'], 32).hex()[:12]}... != published {exp_bid.hex()[:12]}...")
        else:
            report.append(
                f"INFO  SELF-REPORTED build_id matches published digest ({exp_bid.hex()[:12]}..., not hardware-attested)"
            )
    else:
        report.append("UNCHECKED build_id not pinned (pass --expect-build-id)")

    # T6.2 / L17 Posture confession check (zero hash => UNMEASURED PASS; nonzero requires posture.json)
    open_brh = _as_bytes(o_body.get("boot_report_hash", "00" * 32), 32)
    if status_path.exists():
        st_brh = _as_bytes(st.get("body", {}).get("boot_report_hash", open_brh.hex()), 32)
        if st_brh != open_brh:
            fail_line("POSTURE_MISMATCH: status.json boot_report_hash contradicts epoch_open.json")
    posture_path = bundle_dir / "posture.json"
    if open_brh == b"\x00" * 32:
        if posture_path.exists():
            fail_line("POSTURE_MISMATCH: posture.json present while boot_report_hash is zero")
        else:
            report.append(
                "PLATFORM_POSTURE: UNMEASURED (legacy/S_RC build — self-reported; a reflashed device can omit or lie)"
            )
    else:
        if not posture_path.exists():
            fail_line(
                "POSTURE_UNVERIFIED: nonzero boot_report_hash without posture.json (self-reported; a reflashed device can omit or lie)"
            )
        else:
            pdata = _safe_read_json(posture_path)
            if not isinstance(pdata, dict):
                raise TypeError("posture.json must be a JSON object")
            anti_rb = pdata["anti_rollback"]
            revs = pdata["revocations"]
            if len(anti_rb) != 7 or len(revs) != 12:
                raise ValueError("posture.json array lengths must be anti_rollback=7, revocations=12")
            p_raw = bytearray()
            p_raw.append(int(pdata["version"]) & 0xFF)
            for key in (
                "developer_mode",
                "oem_mode",
                "paranoid_mode",
                "paranoid_mode_dupe",
                "possible_attacks",
                "boot0_pubkey_fail",
                "boot1_pubkey_fail",
                "early_boot_count",
            ):
                p_raw.extend(int(pdata[key]).to_bytes(4, "big"))
            for w in anti_rb:
                p_raw.extend(int(w).to_bytes(4, "big"))
            for w in revs:
                p_raw.extend(int(w).to_bytes(4, "big"))
            recomputed = hashlib.sha256(b"GO-POSTURE-v1" + bytes(p_raw)).digest()
            if recomputed != open_brh:
                fail_line(
                    f"POSTURE_MISMATCH: posture.json digest {recomputed.hex()[:12]}... != boot_report_hash {open_brh.hex()[:12]}..."
                )
            else:
                mode_str = (
                    "DEVELOPER MODE: anyone with USB can replace this firmware"
                    if int(pdata["developer_mode"]) != 0
                    else "LOCKED BOOT MODE"
                )
                report.append(
                    f"PLATFORM_POSTURE: {mode_str} (self-reported; a reflashed device can omit or lie)"
                )

    if prev_close_path is not None:
        prev_stmt = json.loads(prev_close_path.read_text())
        se_p = check_suite(int(prev_stmt["body"].get("suite_id", 0)), dev_id_str, witness, active_suites)
        if se_p is not None:
            return 3, [f"FAIL  {se_p}: prev_close suite={prev_stmt['body'].get('suite_id')}"]
        if not verify_statement(b"GO-CLOSE-v2", encode_epoch_close_fixed, prev_stmt, signing_pk):
            fail_line("previous close signature INVALID")
        else:
            prev_bytes = encode_epoch_close_fixed(prev_stmt["body"])
            expected_prev_hash = sha256_tagged(b"GO-CLOSE-HASH-v2", prev_bytes)
            if _as_bytes(c_body["previous_close_hash"]) != expected_prev_hash or epoch != int(prev_stmt["body"]["epoch"]) + 1:
                fail_line("previous_close_hash chain mismatch")
            else:
                pass_line("previous_close_hash chains cleanly to prior EpochClose")
    elif epoch == 1 and _as_bytes(c_body["previous_close_hash"]) != b"\x00" * 32:
        fail_line("epoch 1 previous_close_hash must be zero")
    elif epoch > 1:
        report.append("UNCHECKED previous close chaining (pass --prev-close)")

    beacon = _as_bytes(c_body["beacon"], 32)
    if sha256_tagged(b"GO-BEACON-v2", beacon) == _as_bytes(o_body["beacon_commitment"], 32):
        pass_line("close beacon matches open beacon_commitment")
    else:
        fail_line("BEACON_MISMATCH: close beacon contradicts open beacon_commitment")

    elapsed_ms = int(c_body["closed_at_ms"]) - int(o_body["opened_at_ms"])
    if int(c_body["closed_at_ms"]) < int(o_body["opened_at_ms"]) or elapsed_ms < int(o_body["min_window_ms"]):
        fail_line(f"epoch closed before min_window_ms ({elapsed_ms} < {o_body['min_window_ms']})")
    if "max_window_ms" in o_body and elapsed_ms > int(o_body["max_window_ms"]):
        fail_line(f"epoch closed after max_window_ms ({elapsed_ms} > {o_body['max_window_ms']})")

    open_ctr = int(c_body["opening_counter_value"])
    close_ctr = int(c_body["closing_counter_value"])
    if close_ctr < open_ctr:
        fail_line("ROLLBACK: closing_counter_value < opening_counter_value")
    if c_body["counter_mode"] == "Epoch" and close_ctr != open_ctr + 1:
        fail_line(f"ROLLBACK: Epoch counter expected {open_ctr + 1}, got {close_ctr}")

    w_ctr_eff = witness_counter
    if witness_path is not None and dev_id_str in witness.get("counters", {}):
        file_w_ctr = int(witness["counters"][dev_id_str])
        w_ctr_eff = file_w_ctr if w_ctr_eff is None else max(w_ctr_eff, file_w_ctr)
    if w_ctr_eff is not None:
        if w_ctr_eff > close_ctr:
            fail_line(f"ROLLBACK: persistent witness counter ({w_ctr_eff}) ahead of close ({close_ctr})")
    elif witness_path is None:
        report.append("UNCHECKED persisted witness state (pass --witness)")

    accepted = json.loads((bundle_dir / "accepted.json").read_text())
    if len(accepted) > MAX_INTENTS_PER_EPOCH:
        fail_line(f"accepted count {len(accepted)} > MAX_INTENTS_PER_EPOCH ({MAX_INTENTS_PER_EPOCH})")
    if len(accepted) != int(c_body["accepted_count"]):
        fail_line(f"accepted count {len(accepted)} != close.accepted_count {c_body['accepted_count']}")

    by_seq = sorted(accepted, key=lambda row: int(row["sequence"]))
    root = b"\x00" * 32
    roots_by_seq: dict[int, bytes] = {}
    seen_nonces: set[tuple[bytes, int]] = set()
    seen_tx_ids: set[bytes] = set()
    seq_ok = True
    tx_by_seq: dict[int, tuple[bytes, bytes]] = {}
    seq_by_tx: dict[str, int] = {}

    for idx, entry in enumerate(by_seq, start=1):
        if int(entry["sequence"]) != idx:
            fail_line(f"sequence gap at index {idx}: got {entry['sequence']}")
            seq_ok = False
        raw_intent = bytes.fromhex(entry["intent_hex"])
        valid, reason, tx_id = decode_and_verify_intent(raw_intent, epoch)
        if not valid:
            fail_line(f"intent seq {idx} invalid: {reason}")
        if tx_id.hex() != entry["tx_id"]:
            fail_line(f"tx_id mismatch at seq {idx}")
        if tx_id in seen_tx_ids:
            fail_line(f"duplicate tx_id in accepted.json at seq {idx}")
        seen_tx_ids.add(tx_id)
        nonce_key = (raw_intent[10:42], int.from_bytes(raw_intent[42:50], "big"))
        if nonce_key in seen_nonces:
            fail_line(f"duplicate sender nonce at seq {idx}")
        seen_nonces.add(nonce_key)
        c_hash = bytes.fromhex(entry["cell_hash"])
        leaf = sha256_tagged(
            b"GO-LEAF-v1",
            epoch.to_bytes(8, "big"),
            idx.to_bytes(8, "big"),
            tx_id,
            c_hash,
        )
        root = sha256_tagged(b"GO-ROOT-v1", root, leaf)
        roots_by_seq[idx] = root
        tx_by_seq[idx] = (tx_id, c_hash)
        seq_by_tx[tx_id.hex()] = idx

    if seq_ok and len(by_seq) == int(c_body["accepted_count"]):
        pass_line(f"accepted sequence is gapless: 1..{len(accepted)}")

    if _as_bytes(c_body["final_transcript_root"]) == root:
        pass_line("transcript root matches signed close")
    else:
        fail_line("final_transcript_root mismatch")

    expected_sorted = sorted(
        by_seq,
        key=lambda row: (
            sha256_tagged(b"GO-ORD-v2", beacon, bytes.fromhex(row["tx_id"])),
            bytes.fromhex(row["tx_id"]),
        ),
    )
    order_ok = True
    ordered_tx_ids: list[bytes] = []
    for pos, (actual_row, exp_row) in enumerate(zip(accepted, expected_sorted), start=1):
        if actual_row["tx_id"] != exp_row["tx_id"] or int(actual_row.get("final_position", pos)) != pos:
            fail_line(f"beacon-sorted final_position {pos} mismatch")
            order_ok = False
        ordered_tx_ids.append(bytes.fromhex(actual_row["tx_id"]))
    olist = sha256_tagged(b"GO-ORDER-v2", *ordered_tx_ids)
    if order_ok and _as_bytes(c_body["ordered_list_hash"]) == olist:
        pass_line("beacon-sorted ordered list hash matches signed close")
    else:
        fail_line("ordered_list_hash mismatch")

    receipts_dir = bundle_dir / "receipts"
    if receipts_dir.exists():
        receipt_files = sorted(receipts_dir.glob("*.json"))
        all_receipts_ok = True
        seen_seqs: set[int] = set()
        for r_path in receipt_files:
            r_stmt = json.loads(r_path.read_text())
            se = check_suite(int(r_stmt["body"].get("suite_id", 0)), dev_id_str, witness, active_suites)
            if se is not None:
                return 3, [f"FAIL  {se}: receipt {r_path.name} suite={r_stmt['body'].get('suite_id')}"]
            if not verify_statement(b"GO-RECEIPT-v2", encode_receipt_fixed, r_stmt, signing_pk):
                fail_line(f"receipt signature invalid: {r_path.name}")
                all_receipts_ok = False
                continue
            rb = r_stmt["body"]
            seq = int(rb["sequence"])
            if seq < 1 or seq > len(by_seq) or seq in seen_seqs:
                fail_line(f"receipt {r_path.name} invalid/duplicate sequence {seq}")
                all_receipts_ok = False
                continue
            seen_seqs.add(seq)
            exp_tx_id, exp_c_hash = tx_by_seq[seq]
            if (
                int(rb["protocol_version"]) != PROTOCOL_VERSION
                or int(rb["suite_id"]) != suite_id
                or _as_bytes(rb["device_id"]) != expected_dev_id
                or int(rb["epoch"]) != epoch
                or int(rb["accepted_count"]) != seq
                or _as_bytes(rb["tx_id"]) != exp_tx_id
                or _as_bytes(rb["cell_hash"]) != exp_c_hash
                or _as_bytes(rb["transcript_root"]) != roots_by_seq[seq]
                or rb["counter_mode"] != c_body["counter_mode"]
                or int(rb["counter_value"]) < open_ctr
                or int(rb["counter_value"]) > close_ctr
                or _as_bytes(rb["validity_rule_hash"]) != expected_v_rule
                or _as_bytes(rb["ordering_rule_hash"]) != expected_o_rule
                or _as_bytes(rb["build_id"]) != _as_bytes(c_body["build_id"])
            ):
                fail_line(f"receipt {r_path.name} field mismatch against accepted journal")
                all_receipts_ok = False
        if len(receipt_files) != len(by_seq):
            fail_line(f"receipt count {len(receipt_files)} != accepted count {len(by_seq)}")
            all_receipts_ok = False
        if all_receipts_ok and receipt_files:
            pass_line(f"verified {len(receipt_files)} receipts (sigs + roots + rules + counts)")

    exec_ids: list[str] | None = None
    acc_ids = [t.hex() for t in ordered_tx_ids]
    if block_path is not None:
        block = json.loads(block_path.read_text())
        exec_ids = list(block["executed_tx_ids"])
        acc_set = set(acc_ids)
        exec_set = set(exec_ids)

        if len(exec_set) != len(exec_ids):
            fail_line("DUPLICATE_EXECUTION: executed block contains duplicate tx_id")
        for pos, tid in enumerate(acc_ids, start=1):
            if tid not in exec_set:
                fail_line(f"omission: accepted pos {pos} ({tid[:12]}...) missing from executed block")
        for tid in exec_ids:
            if tid not in acc_set:
                fail_line(f"injection: executed tx {tid[:12]}... was not in accepted order")
        if exec_ids == acc_ids:
            pass_line("executed block matches beacon-sorted accepted order exactly")
        elif len(exec_set) == len(exec_ids) and exec_set == acc_set:
            fail_line(f"reordering: executed order {exec_ids} contradicts accepted order {acc_ids}")

    # F7: Verify user-held / witness receipts independently of host bundle!
    ext_paths: list[tuple[str, Path]] = []
    if my_receipt_paths:
        for p in my_receipt_paths:
            ext_paths.append((f"my-receipt:{p.name}", p))
    if witness_receipts_dir is not None and witness_receipts_dir.exists():
        for p in sorted(witness_receipts_dir.iterdir()):
            if p.suffix in (".json", ".txt", ".b64"):
                ext_paths.append((f"witness:{p.name}", p))
    for label, rp in ext_paths:
        r_stmt = _load_receipt_input(rp)
        r_ok, suite_rc, r_lines = _check_external_receipt(
            r_stmt,
            label=label,
            signing_pk=signing_pk,
            expected_dev_id=expected_dev_id,
            epoch=epoch,
            expected_v_rule=expected_v_rule,
            expected_o_rule=expected_o_rule,
            build_id_bytes=_as_bytes(c_body["build_id"], 32),
            final_ordered_ids=acc_ids,
            seq_by_tx=seq_by_tx,
            roots_by_seq=roots_by_seq,
            exec_ids=exec_ids,
            suites=active_suites,
            witness=witness,
        )
        report.extend(r_lines)
        if suite_rc is not None:
            return suite_rc, report
        if not r_ok:
            ok = False

    if ok and update_witness and witness_path is not None:
        witness.setdefault("counters", {})[dev_id_str] = max(
            int(witness.get("counters", {}).get(dev_id_str, 0)), close_ctr
        )
        witness.setdefault("suites", {})[dev_id_str] = max(
            int(witness.get("suites", {}).get(dev_id_str, 0)), suite_id
        )
        witness_path.parent.mkdir(parents=True, exist_ok=True)
        witness_path.write_text(json.dumps(witness, indent=2), encoding="utf-8")
        pass_line(f"updated witness store ({witness_path})")

    report.extend(
        [
            "",
            "NOT PROVEN  physical die genuineness (requires open RTL + specialist IRIS)",
            "NOT PROVEN  transactions dropped before device acceptance",
            "NOT PROVEN  operator motive for downtime",
            "NOT COVERED arbitrary EVM execution validity",
        ]
    )
    return (0 if ok else 1), report


def _rpc_call(rpc_url: str, method: str, params: list[Any]) -> Any:
    req = urllib.request.Request(
        rpc_url,
        data=json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode(),
        headers={"Content-Type": "application/json"},
    )
    with urllib.request.urlopen(req, timeout=10) as resp:
        res = json.loads(resp.read().decode())
    if "error" in res and res["error"] is not None:
        raise RuntimeError(f"RPC error: {res['error']}")
    return res["result"]


def verify_chain_rpc(
    rpc_url: str,
    contract: str,
    epoch: int,
    pinned_device_id: str,
    *,
    prev_close_path: Path | None = None,
    witness_path: Path | None = None,
    update_witness: bool = False,
    my_receipt_paths: list[Path] | None = None,
) -> tuple[int, list[str]]:
    """M3: Kill the host — verify epoch solely from on-chain GlassLog events + pinned device_id."""
    report: list[str] = []
    ok = True
    pinned = pinned_device_id.removeprefix("0x").lower()
    if len(pinned) != 64:
        return 1, ["FAIL  --device-id must be 32-byte hex"]

    witness = (
        json.loads(witness_path.read_text(encoding="utf-8"))
        if witness_path is not None and witness_path.exists()
        else {"counters": {}, "suites": {}}
    )
    logs = _rpc_call(
        rpc_url,
        "eth_getLogs",
        [{"fromBlock": "0x0", "toBlock": "latest", "address": contract}],
    )

    enrolled_keys: tuple[bytes, bytes, int] | None = None
    closes_posted: set[tuple[str, str, str]] = set()
    close_datas: list[tuple[bytes, bytes]] = []
    ordered_lists: list[list[str]] = []
    executed_entries: list[tuple[int, int, int, str]] = []

    for lg in logs:
        topics = [t.lower() for t in lg.get("topics", [])]
        if not topics:
            continue
        t0 = topics[0]
        data = bytes.fromhex(lg.get("data", "0x").removeprefix("0x"))
        if t0 == TOPIC_DEVICE_ENROLLED and len(topics) >= 2:
            if enrolled_keys is None and topics[1].removeprefix("0x") == pinned and len(data) >= 96:
                spk = data[0:32]
                epk = data[32:64]
                sid = data[95]
                # Ignore spoofed permissionless DeviceEnrolled griefing events that don't hash to pinned.
                if sha256_tagged(b"GO-DEVICE-v1", spk, epk, bytes([sid])).hex() == pinned:
                    enrolled_keys = (spk, epk, sid)
        elif t0 == TOPIC_CLOSE_POSTED and len(topics) >= 3:
            ep = int(topics[2], 16)
            if ep == epoch and len(data) >= 64:
                dev = topics[1].removeprefix("0x")
                closes_posted.add((dev, data[0:32].hex(), data[32:64].hex()))
        elif t0 == TOPIC_CLOSE_DATA and len(topics) >= 3:
            ep = int(topics[2], 16)
            if ep == epoch and len(data) >= 64:
                off_c = int.from_bytes(data[0:32], "big")
                off_s = int.from_bytes(data[32:64], "big")
                if off_c + 32 > len(data) or off_s + 32 > len(data):
                    continue
                len_c = int.from_bytes(data[off_c : off_c + 32], "big")
                len_s = int.from_bytes(data[off_s : off_s + 32], "big")
                if off_c + 32 + len_c > len(data) or off_s + 32 + len_s > len(data):
                    continue
                c_bytes = data[off_c + 32 : off_c + 32 + len_c]
                s_bytes = data[off_s + 32 : off_s + 32 + len_s]
                close_datas.append((c_bytes, s_bytes))
        elif t0 == TOPIC_ORDERED_LIST and len(topics) >= 2:
            ep = int(topics[1], 16)
            if ep == epoch and len(data) >= 32:
                off_arr = int.from_bytes(data[0:32], "big")
                if off_arr + 32 > len(data):
                    continue
                n = int.from_bytes(data[off_arr : off_arr + 32], "big")
                if n > MAX_INTENTS_PER_EPOCH * 4 or off_arr + 32 + 32 * n > len(data):
                    continue
                items = [
                    data[off_arr + 32 + 32 * i : off_arr + 64 + 32 * i].hex()
                    for i in range(n)
                ]
                ordered_lists.append(items)
        elif t0 == TOPIC_EXECUTED and len(topics) >= 4:
            ep = int(topics[1], 16)
            if ep == epoch:
                idx = int(topics[2], 16)
                tid = topics[3].removeprefix("0x")
                blk = int(lg["blockNumber"], 16)
                lidx = int(lg["logIndex"], 16)
                executed_entries.append((blk, lidx, idx, tid))

    if enrolled_keys is None:
        return 1, [f"FAIL  INCOMPLETE / DEVICE_NOT_ENROLLED: no valid DeviceEnrolled log for {pinned[:12]}..."]
    spk, epk, sid = enrolled_keys
    se = check_suite(sid, pinned, witness)
    if se is not None:
        return 3, [f"FAIL  {se}: on-chain enrolled suite={sid}"]
    derived_dev = sha256_tagged(b"GO-DEVICE-v1", spk, epk, bytes([sid])).hex()
    if derived_dev != pinned:
        return 1, [f"FAIL  DEVICE_NOT_ENROLLED: DeviceEnrolled keys hash to {derived_dev}, expected {pinned}"]
    report.append(f"PASS  on-chain DeviceEnrolled keys derive pinned device_id ({pinned[:12]}...)")

    if not close_datas:
        return 1, report + [f"FAIL  INCOMPLETE: missing CloseData logs for epoch {epoch}"]

    expected_v_rule = sha256_tagged(b"GO-RULE-v1", VALIDITY_RULE_V2)
    expected_o_rule = sha256_tagged(b"GO-RULE-v1", ORDERING_RULE_V2)

    # Flaw #5: Authenticate CloseData first so permissionless spam/junk events cannot trigger false EQUIVOCATION!
    valid_closes: dict[str, tuple[bytes, bytes, dict[str, Any]]] = {}
    spam_close_data = 0
    for c_bytes, s_bytes in close_datas:
        if len(c_bytes) != 299:
            spam_close_data += 1
            continue
        try:
            cb = decode_epoch_close_fixed(c_bytes)
        except Exception:
            spam_close_data += 1
            continue
        if int(cb["suite_id"]) not in SUITES or int(cb["suite_id"]) < int(witness.get("suites", {}).get(pinned, 0)):
            return 3, [f"FAIL  {check_suite(int(cb['suite_id']), pinned, witness)}: on-chain CloseData suite={cb['suite_id']}"]
        close_dig = sha256_tagged(b"GO-CLOSE-v2", c_bytes)
        if not verify_ed25519_strict(spk, close_dig, s_bytes):
            spam_close_data += 1
            continue
        if (
            int(cb["protocol_version"]) != PROTOCOL_VERSION
            or cb["device_id"] != pinned
            or int(cb["epoch"]) != epoch
            or bytes.fromhex(cb["validity_rule_hash"]) != expected_v_rule
            or bytes.fromhex(cb["ordering_rule_hash"]) != expected_o_rule
        ):
            spam_close_data += 1
            continue
        chash = sha256_tagged(b"GO-CLOSE-HASH-v2", c_bytes).hex()
        valid_closes[chash] = (c_bytes, s_bytes, cb)

    if not valid_closes:
        return 1, report + [f"FAIL  INCOMPLETE: no validly-signed CloseData for epoch {epoch} (ignored {spam_close_data} unauthenticated spam log(s))"]
    if len(valid_closes) > 1:
        return 1, report + [f"FAIL  EQUIVOCATION: {len(valid_closes)} conflicting validly-signed closes logged on chain for epoch {epoch}"]

    actual_chash, (c_bytes, s_bytes, c_body) = next(iter(valid_closes.items()))
    report.append("PASS  on-chain CloseData Ed25519 signature valid")

    matched_posted = [
        (d, ch, lh)
        for (d, ch, lh) in closes_posted
        if d == pinned and ch == actual_chash and lh == c_body["ordered_list_hash"]
    ]
    spam_posted = len(closes_posted) - len(matched_posted)
    if not matched_posted:
        return 1, report + [f"FAIL  INCOMPLETE / EQUIVOCATION: no matching ClosePosted log for signed CloseData (ignored {spam_posted} unmatched post(s))"]

    matched_lists = []
    spam_lists = 0
    for items in ordered_lists:
        computed = sha256_tagged(b"GO-ORDER-v2", *[bytes.fromhex(t) for t in items]).hex()
        if computed == c_body["ordered_list_hash"]:
            matched_lists.append(items)
        else:
            spam_lists += 1
    if not matched_lists:
        return 1, report + [f"FAIL  INCOMPLETE: no OrderedList matches signed CloseData ordered_list_hash (ignored {spam_lists} unmatched list(s))"]

    total_noise = spam_close_data + spam_posted + spam_lists
    if total_noise > 0:
        report.append(f"INFO  ignored {total_noise} unauthenticated/spam GlassLog event(s) (closeData={spam_close_data}, closePosted={spam_posted}, orderedList={spam_lists})")

    ordered_ids = matched_lists[0]

    open_ctr = int(c_body["opening_counter_value"])
    close_ctr = int(c_body["closing_counter_value"])
    if close_ctr < open_ctr or (c_body["counter_mode"] == "Epoch" and close_ctr != open_ctr + 1):
        ok = False
        report.append(f"FAIL  ROLLBACK: invalid on-chain counter progression ({open_ctr} -> {close_ctr}, {c_body['counter_mode']})")
    if witness_path is not None and pinned in witness.get("counters", {}):
        w_ctr = int(witness["counters"][pinned])
        if w_ctr > close_ctr:
            ok = False
            report.append(f"FAIL  ROLLBACK: persistent witness counter ({w_ctr}) ahead of on-chain close ({close_ctr})")
    elif witness_path is None:
        report.append("UNCHECKED persisted witness state (pass --witness)")

    if prev_close_path is not None:
        prev_stmt = json.loads(prev_close_path.read_text())
        se_p = check_suite(int(prev_stmt["body"].get("suite_id", 0)), pinned, witness)
        if se_p is not None:
            return 3, [f"FAIL  {se_p}: prev_close suite={prev_stmt['body'].get('suite_id')}"]
        if not verify_statement(b"GO-CLOSE-v2", encode_epoch_close_fixed, prev_stmt, spk):
            ok = False
            report.append("FAIL  previous close signature INVALID")
        else:
            prev_bytes = encode_epoch_close_fixed(prev_stmt["body"])
            expected_prev_hash = sha256_tagged(b"GO-CLOSE-HASH-v2", prev_bytes).hex()
            if c_body["previous_close_hash"] != expected_prev_hash or epoch != int(prev_stmt["body"]["epoch"]) + 1:
                ok = False
                report.append("FAIL  previous_close_hash chain mismatch")
            else:
                report.append("PASS  previous_close_hash chains cleanly to prior EpochClose")
    elif epoch == 1 and c_body["previous_close_hash"] != ("00" * 32):
        ok = False
        report.append("FAIL  epoch 1 previous_close_hash must be zero")
    elif epoch > 1:
        report.append("UNCHECKED previous close chaining (pass --prev-close)")

    if len(ordered_ids) > MAX_INTENTS_PER_EPOCH or len(ordered_ids) != int(c_body["accepted_count"]):
        ok = False
        report.append(f"FAIL  on-chain OrderedList count {len(ordered_ids)} != CloseData.accepted_count {c_body['accepted_count']} or > {MAX_INTENTS_PER_EPOCH}")
    report.append(f"PASS  on-chain OrderedList ({len(ordered_ids)} txs) matches signed ordered_list_hash")

    executed_entries.sort()
    exec_ids = [t for _, _, _, t in executed_entries]
    exec_set = set(exec_ids)
    ord_set = set(ordered_ids)
    if len(exec_set) != len(exec_ids):
        ok = False
        report.append("FAIL  DUPLICATE_EXECUTION on chain")
    for pos, tid in enumerate(ordered_ids, start=1):
        if tid not in exec_set:
            ok = False
            report.append(f"FAIL  OMISSION ON CHAIN: victim pos {pos} tx_id={tid} missing from Executed logs")
    for tid in exec_ids:
        if tid not in ord_set:
            ok = False
            report.append(f"FAIL  INJECTION ON CHAIN: tx_id={tid} absent from OrderedList")
    if exec_ids == ordered_ids:
        report.append(f"PASS  on-chain Executed logs match signed OrderedList exactly ({len(exec_ids)} txs)")
    elif exec_set == ord_set and len(exec_set) == len(exec_ids):
        ok = False
        report.append("FAIL  REORDERING ON CHAIN: Executed order contradicts OrderedList")

    if my_receipt_paths:
        for rp in my_receipt_paths:
            r_stmt = _load_receipt_input(rp)
            r_ok, suite_rc, r_lines = _check_external_receipt(
                r_stmt,
                label=f"my-receipt:{rp.name}",
                signing_pk=spk,
                expected_dev_id=bytes.fromhex(pinned),
                epoch=epoch,
                expected_v_rule=expected_v_rule,
                expected_o_rule=expected_o_rule,
                build_id_bytes=bytes.fromhex(c_body["build_id"]),
                final_ordered_ids=ordered_ids,
                seq_by_tx={},
                roots_by_seq=None,
                exec_ids=exec_ids,
                suites=SUITES,
                witness=witness,
            )
            report.extend(r_lines)
            if suite_rc is not None:
                return suite_rc, report
            if not r_ok:
                ok = False

    if ok and update_witness and witness_path is not None:
        witness.setdefault("counters", {})[pinned] = max(
            int(witness.get("counters", {}).get(pinned, 0)), close_ctr
        )
        witness.setdefault("suites", {})[pinned] = max(
            int(witness.get("suites", {}).get(pinned, 0)), int(c_body["suite_id"])
        )
        witness_path.parent.mkdir(parents=True, exist_ok=True)
        witness_path.write_text(json.dumps(witness, indent=2), encoding="utf-8")
        report.append(f"PASS  updated witness store ({witness_path})")

    report.extend(
        [
            "",
            "NOT PROVEN  physical die genuineness (requires open RTL + specialist IRIS)",
            "NOT PROVEN  transactions dropped before device acceptance",
            "NOT PROVEN  operator motive for downtime",
            "NOT COVERED arbitrary EVM execution validity",
        ]
    )
    return (0 if ok else 1), report


def main() -> None:
    parser = argparse.ArgumentParser(description="Glass Order v0.2 independent verifier")
    parser.add_argument("pos_bundle", nargs="?", help="Optional positional bundle directory")
    parser.add_argument("pos_block", nargs="?", help="Optional positional executed_block.json")
    parser.add_argument("--bundle", type=Path, help="Evidence bundle directory")
    parser.add_argument("--block", type=Path, help="Executed block JSON")
    parser.add_argument("--expect-device-id", type=str, help="Pinned expected 32-byte device_id hex")
    parser.add_argument("--expect-build-id", type=str, help="Pinned expected 32-byte compile-time build_id hex")
    parser.add_argument("--prev-close", type=Path, help="Prior epoch close.json for chain check")
    parser.add_argument("--witness", type=Path, help="Witness JSON file for counter/suite pinning")
    parser.add_argument("--update-witness", action="store_true", help="Update witness JSON on PASS")
    parser.add_argument("--witness-counter", type=int, help="Minimum expected counter value")
    parser.add_argument("--my-receipt", type=Path, action="append", help="User-held receipt JSON or base64url file")
    parser.add_argument("--witness-receipts", type=Path, help="Directory of independently saved receipts")
    parser.add_argument("--rpc", type=str, help="Anvil/EVM JSON-RPC URL for M3 chain-only verify")
    parser.add_argument("--contract", type=str, help="Deployed GlassLog address")
    parser.add_argument("--epoch", type=int, help="Epoch number for --rpc mode")
    parser.add_argument("--device-id", type=str, help="Pinned device_id hex for --rpc mode")
    args = parser.parse_args()

    if args.rpc:
        if not args.contract or args.epoch is None or not args.device_id:
            print("FAIL  --rpc requires --contract, --epoch, and --device-id")
            sys.exit(2)
        rc, lines = verify_chain_rpc(
            args.rpc,
            args.contract,
            args.epoch,
            args.device_id,
            prev_close_path=args.prev_close,
            witness_path=args.witness,
            update_witness=args.update_witness,
            my_receipt_paths=args.my_receipt,
        )
        print("\n".join(lines))
        sys.exit(rc)

    bdir = args.bundle or (Path(args.pos_bundle) if args.pos_bundle else None)
    if bdir is None:
        parser.print_usage()
        sys.exit(2)
    bpath = args.block or (Path(args.pos_block) if args.pos_block else None)

    rc, lines = verify_bundle(
        bdir,
        bpath,
        expect_device_id=args.expect_device_id or args.device_id,
        expect_build_id=args.expect_build_id,
        prev_close_path=args.prev_close,
        witness_counter=args.witness_counter,
        witness_path=args.witness,
        update_witness=args.update_witness,
        my_receipt_paths=args.my_receipt,
        witness_receipts_dir=args.witness_receipts,
    )
    print("\n".join(lines))
    sys.exit(rc)


if __name__ == "__main__":
    main()
