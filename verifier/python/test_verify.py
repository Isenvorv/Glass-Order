import copy
import json
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from glass_verify import (
    ACTION_POST_MESSAGE,
    ORDERING_RULE_V2,
    PROTOCOL_VERSION,
    SIGNED_BODY_LEN,
    SMALL_ORDER_POINTS,
    SUITE_ID,
    VALIDITY_RULE_V2,
    decode_compact_receipt_b64url,
    encode_epoch_close_fixed,
    encode_epoch_open_fixed,
    encode_receipt_fixed,
    encode_status_fixed,
    fingerprint_words,
    sha256_tagged,
    verify_bundle,
    verify_ed25519_strict,
)


def _sign_stmt(tag: bytes, encoder, body: dict, sk: Ed25519PrivateKey) -> dict:
    raw = encoder(body)
    sig = sk.sign(sha256_tagged(tag, raw))
    return {"body": body, "signature": sig.hex()}


def _make_intent(epoch: int, nonce: int, msg: bytes, sk: Ed25519PrivateKey) -> bytes:
    pk = sk.public_key().public_bytes_raw()
    body = bytearray(SIGNED_BODY_LEN)
    body[0] = PROTOCOL_VERSION
    body[1] = ACTION_POST_MESSAGE
    body[2:10] = epoch.to_bytes(8, "big")
    body[10:42] = pk
    body[42:50] = nonce.to_bytes(8, "big")
    body[50] = len(msg)
    body[51 : 51 + len(msg)] = msg
    sig = sk.sign(sha256_tagged(b"GO-INTENT-SIG-v1", bytes(body)))
    return bytes(body) + sig


def _build_fixture(tmp_path: Path, *, epoch: int = 1, prev_close_hash: str | None = None, open_ctr: int = 0) -> tuple[Path, list[str], dict]:
    tmp_path.mkdir(parents=True, exist_ok=True)
    dev_sk = Ed25519PrivateKey.from_private_bytes(b"\x11" * 32)
    dev_pk = dev_sk.public_key().public_bytes_raw()
    enc_pk = b"\x22" * 32
    dev_id = sha256_tagged(b"GO-DEVICE-v1", dev_pk, enc_pk, bytes([SUITE_ID])).hex()
    v_rule = sha256_tagged(b"GO-RULE-v1", VALIDITY_RULE_V2).hex()
    o_rule = sha256_tagged(b"GO-RULE-v1", ORDERING_RULE_V2).hex()
    zero32 = (b"\x00" * 32).hex()
    prev_h = prev_close_hash or zero32
    beacon = b"\x77" * 32
    b_commit = sha256_tagged(b"GO-BEACON-v2", beacon).hex()

    (tmp_path / "device_public_key.json").write_text(
        json.dumps(
            {
                "device_id": dev_id,
                "signing_public_key": dev_pk.hex(),
                "encryption_public_key": enc_pk.hex(),
                "suite_id": SUITE_ID,
            }
        )
    )

    open_body = {
        "protocol_version": PROTOCOL_VERSION,
        "suite_id": SUITE_ID,
        "device_id": dev_id,
        "epoch": epoch,
        "previous_close_hash": prev_h,
        "opening_counter_value": open_ctr,
        "counter_mode": "Epoch",
        "opened_at_ms": 1000,
        "min_window_ms": 500,
        "max_window_ms": 3600000,
        "beacon_commitment": b_commit,
        "validity_rule_hash": v_rule,
        "ordering_rule_hash": o_rule,
        "build_id": (b"\xaa" * 32).hex(),
        "boot_report_hash": ("00" * 32),
        "encryption_epoch_public_key": enc_pk.hex(),
    }
    (tmp_path / "epoch_open.json").write_text(
        json.dumps(_sign_stmt(b"GO-OPEN-v2", encode_epoch_open_fixed, open_body, dev_sk))
    )

    entries = []
    root = b"\x00" * 32
    (tmp_path / "receipts").mkdir()

    for seq, (seed, msg) in enumerate([(1, b"first"), (2, b"second"), (3, b"third")], start=1):
        usk = Ed25519PrivateKey.from_private_bytes(bytes([seed]) * 32)
        raw = _make_intent(epoch, 1, msg, usk)
        tx_id = sha256_tagged(b"GO-TXID-v1", sha256_tagged(b"GO-TX-v1", raw[:SIGNED_BODY_LEN]))
        c_hash = sha256_tagged(b"GO-CELL-v1", bytes([seq]) * 512)
        leaf = sha256_tagged(
            b"GO-LEAF-v1", epoch.to_bytes(8, "big"), seq.to_bytes(8, "big"), tx_id, c_hash
        )
        root = sha256_tagged(b"GO-ROOT-v1", root, leaf)
        entries.append(
            {
                "sequence": seq,
                "final_position": seq,
                "tx_id": tx_id.hex(),
                "cell_hash": c_hash.hex(),
                "intent_hex": raw.hex(),
            }
        )
        r_body = {
            "protocol_version": PROTOCOL_VERSION,
            "suite_id": SUITE_ID,
            "device_id": dev_id,
            "epoch": epoch,
            "sequence": seq,
            "tx_id": tx_id.hex(),
            "cell_hash": c_hash.hex(),
            "accepted_count": seq,
            "transcript_root": root.hex(),
            "counter_value": open_ctr,
            "counter_mode": "Epoch",
            "validity_rule_hash": v_rule,
            "ordering_rule_hash": o_rule,
            "build_id": (b"\xaa" * 32).hex(),
        }
        (tmp_path / "receipts" / f"{seq:04d}.json").write_text(
            json.dumps(_sign_stmt(b"GO-RECEIPT-v2", encode_receipt_fixed, r_body, dev_sk))
        )

    # Beacon-sorted final order (GO-ORD-v2)
    ordered = sorted(
        entries,
        key=lambda r: (sha256_tagged(b"GO-ORD-v2", beacon, bytes.fromhex(r["tx_id"])), bytes.fromhex(r["tx_id"])),
    )
    for pos, row in enumerate(ordered, start=1):
        row["final_position"] = pos

    (tmp_path / "accepted.json").write_text(json.dumps(ordered))
    ordered_ids = [bytes.fromhex(r["tx_id"]) for r in ordered]
    olist = sha256_tagged(b"GO-ORDER-v2", *ordered_ids)
    close_body = {
        "protocol_version": PROTOCOL_VERSION,
        "suite_id": SUITE_ID,
        "device_id": dev_id,
        "epoch": epoch,
        "previous_close_hash": prev_h,
        "opening_counter_value": open_ctr,
        "closing_counter_value": open_ctr + 1,
        "counter_mode": "Epoch",
        "closed_at_ms": 2000,
        "beacon": beacon.hex(),
        "accepted_count": len(ordered),
        "final_transcript_root": root.hex(),
        "ordered_list_hash": olist.hex(),
        "validity_rule_hash": v_rule,
        "ordering_rule_hash": o_rule,
        "build_id": (b"\xaa" * 32).hex(),
    }
    close_stmt = _sign_stmt(b"GO-CLOSE-v2", encode_epoch_close_fixed, close_body, dev_sk)
    (tmp_path / "close.json").write_text(json.dumps(close_stmt))
    return tmp_path, [r["tx_id"] for r in ordered], close_stmt


def test_honest_execution_passes(tmp_path: Path) -> None:
    bdir, tx_ids, _ = _build_fixture(tmp_path)
    block = tmp_path / "block.json"
    block.write_text(json.dumps({"executed_tx_ids": tx_ids}))
    rc, lines = verify_bundle(bdir, block)
    assert rc == 0, "\n".join(lines)


def test_omission_injection_reordering_duplicate_detected(tmp_path: Path) -> None:
    bdir, tx_ids, _ = _build_fixture(tmp_path)
    blk = tmp_path / "block.json"

    blk.write_text(json.dumps({"executed_tx_ids": [tx_ids[0], tx_ids[2]]}))
    rc, lines = verify_bundle(bdir, blk)
    assert rc == 1 and any("omission:" in l for l in lines)

    blk.write_text(json.dumps({"executed_tx_ids": tx_ids + ["ff" * 32]}))
    rc, lines = verify_bundle(bdir, blk)
    assert rc == 1 and any("injection:" in l for l in lines)

    blk.write_text(json.dumps({"executed_tx_ids": [tx_ids[0], tx_ids[2], tx_ids[1]]}))
    rc, lines = verify_bundle(bdir, blk)
    assert rc == 1 and any("reordering:" in l for l in lines)

    blk.write_text(json.dumps({"executed_tx_ids": [tx_ids[0], tx_ids[0], tx_ids[1], tx_ids[2]]}))
    rc, lines = verify_bundle(bdir, blk)
    assert rc == 1 and any("DUPLICATE_EXECUTION" in l for l in lines)


def test_rollback_not_enrolled_chaining_and_ed25519_strict(tmp_path: Path) -> None:
    d1 = tmp_path / "e1"
    d1.mkdir()
    _, tx1, close1 = _build_fixture(d1, epoch=1, open_ctr=0)
    prev_hash = sha256_tagged(b"GO-CLOSE-HASH-v2", encode_epoch_close_fixed(close1["body"])).hex()

    d2 = tmp_path / "e2"
    d2.mkdir()
    _, tx2, _ = _build_fixture(d2, epoch=2, prev_close_hash=prev_hash, open_ctr=1)
    blk = tmp_path / "b2.json"
    blk.write_text(json.dumps({"executed_tx_ids": tx2}))

    rc, lines = verify_bundle(d2, blk, prev_close_path=d1 / "close.json", witness_counter=2)
    assert rc == 0, "\n".join(lines)

    # F13: Omitting pins emits explicit UNCHECKED warnings
    rc_unpinned, lines_unpinned = verify_bundle(d2, blk)
    assert rc_unpinned == 0
    assert any("UNCHECKED device_id" in l for l in lines_unpinned)
    assert any("UNCHECKED previous close" in l for l in lines_unpinned)
    assert any("UNCHECKED persisted witness" in l for l in lines_unpinned)

    # Persistent witness counter ahead -> ROLLBACK
    rc, lines = verify_bundle(d2, blk, witness_counter=3)
    assert rc == 1 and any("ROLLBACK" in l for l in lines)

    # Wrong enrolled device -> DEVICE_NOT_ENROLLED
    rc, lines = verify_bundle(d2, blk, expect_device_id="aa" * 32)
    assert rc == 1 and any("DEVICE_NOT_ENROLLED" in l for l in lines)

    # F9: 8-word BIP39-en fingerprint
    dev_pk = json.loads((d1 / "device_public_key.json").read_text())
    words = fingerprint_words(bytes.fromhex(dev_pk["device_id"]))
    assert len(words) == 8

    # F12: Complete 8-torsion subgroup + canonical order-2 ec..7f + non-canonical S >= L rejected
    sk = Ed25519PrivateKey.from_private_bytes(b"\x11" * 32)
    pk = sk.public_key().public_bytes_raw()
    msg = b"edge"
    sig = bytearray(sk.sign(msg))
    assert verify_ed25519_strict(pk, msg, bytes(sig))
    sig[63] |= 0x80
    assert not verify_ed25519_strict(pk, msg, bytes(sig))
    assert bytes.fromhex("ec" + "ff" * 30 + "7f") in SMALL_ORDER_POINTS
    for pt in SMALL_ORDER_POINTS:
        assert not verify_ed25519_strict(pt, msg, bytes(sk.sign(msg)))
        forged_sig = bytearray(sk.sign(msg))
        forged_sig[:32] = pt
        assert not verify_ed25519_strict(pk, msg, bytes(forged_sig))


def test_pq_suite_registry_downgrade_and_f7_user_receipts(tmp_path: Path) -> None:
    import base64

    bdir, tx_ids, _ = _build_fixture(tmp_path)
    blk = tmp_path / "block.json"
    blk.write_text(json.dumps({"executed_tx_ids": tx_ids}))

    # Unknown suite 9 -> UNSUPPORTED_SUITE with exit code 3
    bad_dir = tmp_path / "suite9"
    bad_dir.mkdir()
    _build_fixture(bad_dir)
    dp = json.loads((bad_dir / "device_public_key.json").read_text())
    dp["suite_id"] = 9
    (bad_dir / "device_public_key.json").write_text(json.dumps(dp))
    rc, lines = verify_bundle(bad_dir, blk)
    assert rc == 3 and any("UNSUPPORTED_SUITE" in l for l in lines)

    # Witness holds suite 2, bundle is suite 1 -> SUITE_DOWNGRADE with exit code 3
    wpath = tmp_path / "witness.json"
    dev_id = json.loads((bdir / "device_public_key.json").read_text())["device_id"]
    wpath.write_text(json.dumps({"counters": {dev_id: 0}, "suites": {dev_id: 2}}))
    rc_dg, lines_dg = verify_bundle(bdir, blk, witness_path=wpath)
    assert rc_dg == 3 and any("SUITE_DOWNGRADE" in l for l in lines_dg)

    # With suite 2 registered in a test only, flipping suite byte in signed Open -> signature INVALID
    flip_dir = tmp_path / "suite_flip"
    flip_dir.mkdir()
    _build_fixture(flip_dir)
    op = json.loads((flip_dir / "epoch_open.json").read_text())
    op["body"]["suite_id"] = 2
    (flip_dir / "epoch_open.json").write_text(json.dumps(op))
    rc_f, lines_f = verify_bundle(
        flip_dir, blk, suites={1: {"sig": "ed25519_strict"}, 2: {"sig": "ed25519_strict"}}
    )
    assert rc_f == 1 and any("epoch_open signature INVALID" in l for l in lines_f)

    # F7 + M1: user-held compact base64url receipt detects OMISSION_AT_CLOSE if omitted from close
    r1 = json.loads((bdir / "receipts" / "0001.json").read_text())
    compact = encode_receipt_fixed(r1["body"]) + bytes.fromhex(r1["signature"])
    b64 = base64.urlsafe_b64encode(compact).decode().rstrip("=")
    assert len(b64) == 431
    assert decode_compact_receipt_b64url(b64)["body"]["tx_id"] == r1["body"]["tx_id"]
    my_r = tmp_path / "my_receipt.txt"
    my_r.write_text(b64)
    rc_ok, lines_ok = verify_bundle(bdir, blk, my_receipt_paths=[my_r])
    assert rc_ok == 0 and any("RECEIPT_AUTHENTIC" in l and "YES" in l for l in lines_ok)

    # Forged signature on user-held receipt fails authenticity cleanly (negative control)
    bad_compact = bytearray(compact)
    bad_compact[-1] ^= 0xFF
    bad_r = tmp_path / "bad_receipt.txt"
    bad_r.write_text(base64.urlsafe_b64encode(bytes(bad_compact)).decode().rstrip("="))
    rc_bad, lines_bad = verify_bundle(bdir, blk, my_receipt_paths=[bad_r])
    assert rc_bad == 1 and any("RECEIPT_AUTHENTIC" in l and "NO" in l for l in lines_bad)

    # Forged status.json signature fails (F7)
    st_dir = tmp_path / "bad_status"
    st_dir.mkdir()
    _, st_tx, _ = _build_fixture(st_dir)
    dev_sk = Ed25519PrivateKey.from_private_bytes(b"\x11" * 32)
    st_body = {
        "protocol_version": PROTOCOL_VERSION,
        "suite_id": SUITE_ID,
        "challenge_nonce": ("aa" * 32),
        "device_id": dev_id,
        "epoch": 1,
        "state": "Closed",
        "rollback_detected": False,
        "provisioned": True,
        "next_sequence": 4,
        "accepted_count": 3,
        "transcript_root": ("00" * 32),
        "previous_close_hash": ("00" * 32),
        "counter_value": 1,
        "counter_mode": "Epoch",
        "beacon_commitment": ("00" * 32),
        "remaining_intent_capacity": 64,
        "validity_rule_hash": sha256_tagged(b"GO-RULE-v1", VALIDITY_RULE_V2).hex(),
        "ordering_rule_hash": sha256_tagged(b"GO-RULE-v1", ORDERING_RULE_V2).hex(),
        "build_id": ("aa" * 32),
        "boot_report_hash": ("00" * 32),
    }
    st_stmt = _sign_stmt(b"GO-STATUS-v2", encode_status_fixed, st_body, dev_sk)
    st_stmt["body"]["epoch"] = 99  # tamper after signing!
    (st_dir / "status.json").write_text(json.dumps(st_stmt))
    st_blk = st_dir / "block.json"
    st_blk.write_text(json.dumps({"executed_tx_ids": st_tx}))
    rc_st, lines_st = verify_bundle(st_dir, st_blk)
    assert rc_st == 1 and any("status.json signature INVALID" in l for l in lines_st)


def test_mutation_every_field_changes_verdict(tmp_path: Path) -> None:
    """D12: flipping one bit in any field of any artifact changes PASS to FAIL."""
    bdir, tx_ids, _ = _build_fixture(tmp_path)
    blk_path = tmp_path / "block.json"
    blk_path.write_text(json.dumps({"executed_tx_ids": tx_ids}))
    rc, _ = verify_bundle(bdir, blk_path)
    assert rc == 0

    def flip_hex_first_bit(s: str) -> str:
        raw = bytearray.fromhex(s)
        raw[0] ^= 0x01
        return raw.hex()

    def flip_field(val):
        if isinstance(val, int):
            return val ^ 1
        if isinstance(val, str):
            try:
                bytes.fromhex(val)
                return flip_hex_first_bit(val)
            except ValueError:
                return "Strict" if val != "Strict" else "Epoch"
        raise TypeError(val)

    for fname in ["device_public_key.json", "epoch_open.json", "close.json", "receipts/0001.json"]:
        p = bdir / fname
        orig = json.loads(p.read_text())
        target = orig["body"] if "body" in orig else orig
        for key in list(target.keys()):
            mut = copy.deepcopy(orig)
            mt = mut["body"] if "body" in mut else mut
            mt[key] = flip_field(mt[key])
            p.write_text(json.dumps(mut))
            res_rc, _ = verify_bundle(bdir, blk_path)
            assert res_rc != 0, f"Mutation in {fname}:{key} was NOT detected!"
        if "signature" in orig:
            mut = copy.deepcopy(orig)
            mut["signature"] = flip_hex_first_bit(mut["signature"])
            p.write_text(json.dumps(mut))
            res_rc, _ = verify_bundle(bdir, blk_path)
            assert res_rc != 0, f"Mutation in {fname}:signature was NOT detected!"
        p.write_text(json.dumps(orig))

    # Also mutate every field in accepted.json[0] and executed_block.json
    acc_p = bdir / "accepted.json"
    orig_acc = json.loads(acc_p.read_text())
    for key in ["sequence", "final_position", "tx_id", "cell_hash", "intent_hex"]:
        mut_acc = copy.deepcopy(orig_acc)
        mut_acc[0][key] = flip_field(mut_acc[0][key])
        acc_p.write_text(json.dumps(mut_acc))
        res_rc, _ = verify_bundle(bdir, blk_path)
        assert res_rc != 0, f"Mutation in accepted.json[0]:{key} was NOT detected!"
    acc_p.write_text(json.dumps(orig_acc))

    mut_blk = {"executed_tx_ids": [flip_hex_first_bit(tx_ids[0])] + tx_ids[1:]}
    blk_path.write_text(json.dumps(mut_blk))
    res_rc, _ = verify_bundle(bdir, blk_path)
    assert res_rc != 0, "Mutation in executed_block.json was NOT detected!"


def _abi_u64(v: int) -> bytes:
    return v.to_bytes(32, "big")


def _abi_bytes(b: bytes) -> bytes:
    pad = (32 - (len(b) % 32)) % 32
    return _abi_u64(len(b)) + b + (b"\x00" * pad)


def test_rpc_cross_epoch_replay_spoofed_enroll_and_conflicting_ordered_list(
    tmp_path: Path, monkeypatch
) -> None:
    import glass_verify as gv

    bdir, tx_ids, _ = _build_fixture(tmp_path)
    dev = json.loads((bdir / "device_public_key.json").read_text())
    close_stmt = json.loads((bdir / "close.json").read_text())
    c_bytes = encode_epoch_close_fixed(close_stmt["body"])
    s_bytes = bytes.fromhex(close_stmt["signature"])
    c_hash = sha256_tagged(b"GO-CLOSE-HASH-v2", c_bytes)
    l_hash = bytes.fromhex(close_stmt["body"]["ordered_list_hash"])
    spk = bytes.fromhex(dev["signing_public_key"])
    epk = bytes.fromhex(dev["encryption_public_key"])
    dev_id_hex = dev["device_id"]

    # ABI-encode CloseData(c_bytes, s_bytes) and OrderedList(tx_ids)
    cb = _abi_bytes(c_bytes)
    sb = _abi_bytes(s_bytes)
    close_data_hex = "0x" + (_abi_u64(64) + _abi_u64(64 + len(cb)) + cb + sb).hex()
    olist_hex = "0x" + (
        _abi_u64(32) + _abi_u64(len(tx_ids)) + b"".join(bytes.fromhex(t) for t in tx_ids)
    ).hex()

    def mk_logs(topic_epoch: int, spoof_after: bool = False, extra_olist: bool = False):
        ep_topic = "0x" + topic_epoch.to_bytes(32, "big").hex()
        logs = [
            {
                "blockNumber": "0x1",
                "logIndex": "0x0",
                "topics": [gv.TOPIC_DEVICE_ENROLLED, "0x" + dev_id_hex],
                "data": "0x" + (spk + epk + _abi_u64(1)).hex(),
            },
            {
                "blockNumber": "0x2",
                "logIndex": "0x0",
                "topics": [gv.TOPIC_CLOSE_POSTED, "0x" + dev_id_hex, ep_topic],
                "data": "0x" + (c_hash + l_hash).hex(),
            },
            {
                "blockNumber": "0x2",
                "logIndex": "0x1",
                "topics": [gv.TOPIC_CLOSE_DATA, "0x" + dev_id_hex, ep_topic],
                "data": close_data_hex,
            },
            {
                "blockNumber": "0x2",
                "logIndex": "0x2",
                "topics": [gv.TOPIC_ORDERED_LIST, ep_topic],
                "data": olist_hex,
            },
        ]
        if spoof_after:
            # Spoofed permissionless DeviceEnrolled claiming attacker keys under victim dev_id
            logs.insert(
                1,
                {
                    "blockNumber": "0x1",
                    "logIndex": "0x1",
                    "topics": [gv.TOPIC_DEVICE_ENROLLED, "0x" + dev_id_hex],
                    "data": "0x" + (b"\x99" * 32 + b"\x88" * 32 + _abi_u64(99)).hex(),
                },
            )
        if extra_olist:
            rev = list(reversed(tx_ids))
            rev_hex = "0x" + (
                _abi_u64(32) + _abi_u64(len(rev)) + b"".join(bytes.fromhex(t) for t in rev)
            ).hex()
            logs.append(
                {
                    "blockNumber": "0x2",
                    "logIndex": "0x3",
                    "topics": [gv.TOPIC_ORDERED_LIST, ep_topic],
                    "data": rev_hex,
                }
            )
        for i, tid in enumerate(tx_ids, start=1):
            logs.append(
                {
                    "blockNumber": "0x3",
                    "logIndex": hex(i),
                    "topics": [
                        gv.TOPIC_EXECUTED,
                        ep_topic,
                        "0x" + i.to_bytes(32, "big").hex(),
                        "0x" + tid,
                    ],
                    "data": "0x",
                }
            )
        return logs

    # Case 1: Permissionless spoofed DeviceEnrolled event MUST be ignored when real keys hash to dev_id
    monkeypatch.setattr(gv, "_rpc_call", lambda *_a, **_kw: mk_logs(1, spoof_after=True))
    rc_spoof, lines_spoof = gv.verify_chain_rpc("http://mock", "0x01", 1, dev_id_hex)
    assert rc_spoof == 0, "\n".join(lines_spoof)

    # Case 2: Valid epoch-1 CloseData replayed into epoch-2 topic MUST fail
    monkeypatch.setattr(gv, "_rpc_call", lambda *_a, **_kw: mk_logs(2))
    rc_replay, lines_replay = gv.verify_chain_rpc("http://mock", "0x01", 2, dev_id_hex)
    assert rc_replay == 1 and any("no validly-signed CloseData" in l or "mismatch" in l for l in lines_replay)

    # Case 3: Conflicting OrderedList events alongside 1 valid CloseData are treated as spam, whereas
    # Case 4 (below) tests two validly-signed DIFFERENT closes -> EQUIVOCATION!
    monkeypatch.setattr(gv, "_rpc_call", lambda *_a, **_kw: mk_logs(1, extra_olist=True))
    rc_olist, lines_olist = gv.verify_chain_rpc("http://mock", "0x01", 1, dev_id_hex)
    assert rc_olist == 0 and any("ignored" in l and "orderedList=1" in l for l in lines_olist)


def test_withheld_close_max_window_and_glasslog_spam_vs_equivocation(tmp_path: Path, monkeypatch) -> None:
    import glass_verify as gv

    # B7: prev_close_missing fixture -> PREV_CLOSE_MISSING (unattributable)
    ev_wc = Path(__file__).resolve().parent.parent.parent / "evidence" / "prev_close_missing"
    rc_wc, lines_wc = gv.verify_bundle(ev_wc)
    assert rc_wc == 1 and any("PREV_CLOSE_MISSING" in l for l in lines_wc)

    # B3: build_id mismatch -> BUILD_UNKNOWN
    bdir_b, tx_ids_b, _ = _build_fixture(tmp_path / "b3")
    blk_b = tmp_path / "block_b3.json"
    blk_b.write_text(json.dumps({"executed_tx_ids": tx_ids_b}))
    rc_b, lines_b = gv.verify_bundle(bdir_b, blk_b, expect_build_id="12" * 32)
    assert rc_b == 1 and any("BUILD_UNKNOWN" in l for l in lines_b)

    # Flaw #4: Over-long window (closed - opened > max_window_ms) -> FAIL
    bdir, tx_ids, _ = _build_fixture(tmp_path)
    blk = tmp_path / "block.json"
    blk.write_text(json.dumps({"executed_tx_ids": tx_ids}))
    dev_sk = Ed25519PrivateKey.from_private_bytes(b"\x11" * 32)
    op = json.loads((bdir / "epoch_open.json").read_text())
    op["body"]["max_window_ms"] = 100
    (bdir / "epoch_open.json").write_text(json.dumps(_sign_stmt(b"GO-OPEN-v2", encode_epoch_open_fixed, op["body"], dev_sk)))
    rc_over, lines_over = gv.verify_bundle(bdir, blk)
    assert rc_over == 1 and any("max_window_ms" in l for l in lines_over)

    # Flaw #5: Permissionless spam (junk CloseData + junk ClosePosted + junk OrderedList) + 1 valid close -> PASS;
    # Two DIFFERENT validly signed closes -> EQUIVOCATION!
    dev = json.loads((bdir / "device_public_key.json").read_text())
    close_stmt = json.loads((bdir / "close.json").read_text())
    c_bytes = encode_epoch_close_fixed(close_stmt["body"])
    s_bytes = bytes.fromhex(close_stmt["signature"])
    c_hash = sha256_tagged(b"GO-CLOSE-HASH-v2", c_bytes)
    l_hash = bytes.fromhex(close_stmt["body"]["ordered_list_hash"])
    spk = bytes.fromhex(dev["signing_public_key"])
    epk = bytes.fromhex(dev["encryption_public_key"])
    dev_id_hex = dev["device_id"]

    # Second DIFFERENT close genuinely signed by dev_sk (e.g. from fork/equivocation)
    alt_body = copy.deepcopy(close_stmt["body"])
    alt_body["closed_at_ms"] = int(alt_body["closed_at_ms"]) + 10
    alt_stmt = _sign_stmt(b"GO-CLOSE-v2", encode_epoch_close_fixed, alt_body, dev_sk)
    alt_bytes = encode_epoch_close_fixed(alt_stmt["body"])
    alt_sig = bytes.fromhex(alt_stmt["signature"])

    ep_topic = "0x" + (1).to_bytes(32, "big").hex()
    cb = _abi_bytes(c_bytes)
    sb = _abi_bytes(s_bytes)
    valid_logs = [
        {"blockNumber": "0x1", "logIndex": "0x0", "topics": [gv.TOPIC_DEVICE_ENROLLED, "0x" + dev_id_hex], "data": "0x" + (spk + epk + _abi_u64(1)).hex()},
        {"blockNumber": "0x2", "logIndex": "0x0", "topics": [gv.TOPIC_CLOSE_POSTED, "0x" + dev_id_hex, ep_topic], "data": "0x" + (c_hash + l_hash).hex()},
        {"blockNumber": "0x2", "logIndex": "0x1", "topics": [gv.TOPIC_CLOSE_DATA, "0x" + dev_id_hex, ep_topic], "data": "0x" + (_abi_u64(64) + _abi_u64(64 + len(cb)) + cb + sb).hex()},
        {"blockNumber": "0x2", "logIndex": "0x2", "topics": [gv.TOPIC_ORDERED_LIST, ep_topic], "data": "0x" + (_abi_u64(32) + _abi_u64(len(tx_ids)) + b"".join(bytes.fromhex(t) for t in tx_ids)).hex()},
    ] + [
        {"blockNumber": "0x3", "logIndex": hex(i), "topics": [gv.TOPIC_EXECUTED, ep_topic, "0x" + i.to_bytes(32, "big").hex(), "0x" + tid], "data": "0x"}
        for i, tid in enumerate(tx_ids, start=1)
    ]

    junk_cb = _abi_bytes(c_bytes)
    junk_sb = _abi_bytes(b"\x99" * 64)
    spam_logs = valid_logs + [
        {"blockNumber": "0x2", "logIndex": "0xa", "topics": [gv.TOPIC_CLOSE_POSTED, "0x" + dev_id_hex, ep_topic], "data": "0x" + (b"\xde" * 64).hex()},
        {"blockNumber": "0x2", "logIndex": "0xb", "topics": [gv.TOPIC_CLOSE_DATA, "0x" + dev_id_hex, ep_topic], "data": "0x" + (_abi_u64(64) + _abi_u64(64 + len(junk_cb)) + junk_cb + junk_sb).hex()},
    ]
    monkeypatch.setattr(gv, "_rpc_call", lambda *_a, **_kw: spam_logs)
    rc_spam, lines_spam = gv.verify_chain_rpc("http://mock", "0x01", 1, dev_id_hex)
    assert rc_spam == 0 and any("ignored" in l for l in lines_spam), "\n".join(lines_spam)

    ab = _abi_bytes(alt_bytes)
    asig = _abi_bytes(alt_sig)
    eq_logs = valid_logs + [
        {"blockNumber": "0x2", "logIndex": "0xc", "topics": [gv.TOPIC_CLOSE_DATA, "0x" + dev_id_hex, ep_topic], "data": "0x" + (_abi_u64(64) + _abi_u64(64 + len(ab)) + ab + asig).hex()},
    ]
    monkeypatch.setattr(gv, "_rpc_call", lambda *_a, **_kw: eq_logs)
    rc_eq, lines_eq = gv.verify_chain_rpc("http://mock", "0x01", 1, dev_id_hex)
    assert rc_eq == 1 and any("EQUIVOCATION" in l for l in lines_eq)


def test_posture_v1_confession_and_mismatch(tmp_path: Path) -> None:
    import hashlib
    dev_sk = Ed25519PrivateKey.from_private_bytes(b"\x11" * 32)
    bdir, tx_ids, _ = _build_fixture(tmp_path)
    blk = tmp_path / "blk.json"
    blk.write_text(json.dumps({"executed_tx_ids": tx_ids}))

    # 1. Legacy all-zero hash still PASSes as UNMEASURED
    rc_zero, lines_zero = verify_bundle(bdir, blk)
    assert rc_zero == 0 and any("PLATFORM_POSTURE: UNMEASURED" in l for l in lines_zero)

    # 2. Valid PostureV1 with matching boot_report_hash -> PASS + L17 confession
    posture = {
        "version": 1,
        "developer_mode": 1,
        "oem_mode": 0,
        "paranoid_mode": 0,
        "paranoid_mode_dupe": 0,
        "possible_attacks": 0,
        "boot0_pubkey_fail": 0,
        "boot1_pubkey_fail": 0,
        "early_boot_count": 14,
        "anti_rollback": [1, 1, 1, 1, 1, 0, 0],
        "revocations": [0] * 12,
    }
    p_raw = bytearray([posture["version"]])
    for k in ("developer_mode", "oem_mode", "paranoid_mode", "paranoid_mode_dupe", "possible_attacks", "boot0_pubkey_fail", "boot1_pubkey_fail", "early_boot_count"):
        p_raw.extend(posture[k].to_bytes(4, "big"))
    for w in posture["anti_rollback"] + posture["revocations"]:
        p_raw.extend(w.to_bytes(4, "big"))
    brh = hashlib.sha256(b"GO-POSTURE-v1" + bytes(p_raw)).hexdigest()

    open_stmt = json.loads((bdir / "epoch_open.json").read_text())
    open_stmt["body"]["boot_report_hash"] = brh
    open_stmt = _sign_stmt(b"GO-OPEN-v2", encode_epoch_open_fixed, open_stmt["body"], dev_sk)
    (bdir / "epoch_open.json").write_text(json.dumps(open_stmt))
    (bdir / "posture.json").write_text(json.dumps(posture))

    rc_ok, lines_ok = verify_bundle(bdir, blk)
    assert rc_ok == 0, "\n".join(lines_ok)
    assert any("DEVELOPER MODE: anyone with USB can replace this firmware" in l and "self-reported; a reflashed device can omit or lie" in l for l in lines_ok)

    # 3. Flip one posture bit -> POSTURE_MISMATCH
    bad_p = dict(posture, developer_mode=0)
    (bdir / "posture.json").write_text(json.dumps(bad_p))
    rc_mm, lines_mm = verify_bundle(bdir, blk)
    assert rc_mm == 1 and any("POSTURE_MISMATCH" in l for l in lines_mm)

    # 4. Nonzero hash without posture.json -> POSTURE_UNVERIFIED
    (bdir / "posture.json").unlink()
    rc_uv, lines_uv = verify_bundle(bdir, blk)
    assert rc_uv == 1 and any("POSTURE_UNVERIFIED" in l for l in lines_uv)
