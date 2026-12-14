import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  verifyBundle,
  verifyStandaloneReceipt,
  encodeReceiptFixed,
  asBytes,
  sha256Tagged,
} from './glass_verify.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const rootDir = path.resolve(__dirname, '..', '..');

function loadBundle(relDir) {
  const dir = path.join(rootDir, relDir);
  const filesMap = { receipts: [] };
  for (const name of ['device_public_key.json', 'epoch_open.json', 'accepted.json', 'close.json', 'executed_block.json', 'status.json']) {
    const p = path.join(dir, name);
    if (fs.existsSync(p)) filesMap[name] = JSON.parse(fs.readFileSync(p, 'utf8'));
  }
  const rDir = path.join(dir, 'receipts');
  if (fs.existsSync(rDir)) {
    for (const f of fs.readdirSync(rDir).filter((x) => x.endsWith('.json')).sort()) {
      filesMap.receipts.push([f, JSON.parse(fs.readFileSync(path.join(rDir, f), 'utf8'))]);
    }
  }
  return filesMap;
}

test('JS verifier matches Python across static fixtures (valid, omission, injection, reordering, recovery, rollback)', async () => {
  const valid = await verifyBundle(loadBundle('evidence/valid'));
  assert.equal(valid.ok, true, valid.lines.join('\n'));
  assert.equal(valid.verdict, 'PASS');

  const recovery = await verifyBundle(loadBundle('evidence/recovery'));
  assert.equal(recovery.ok, true, recovery.lines.join('\n'));
  assert.equal(recovery.verdict, 'PASS');

  // rollback
  const rollback = await verifyBundle(loadBundle('evidence/rollback'));
  assert.equal(rollback.ok, false);
  assert.ok(rollback.lines.some((l) => l.includes('ROLLBACK')));

  // B7: PREV_CLOSE_MISSING fixture (unattributable)
  const wc = await verifyBundle(loadBundle('evidence/prev_close_missing'));
  assert.equal(wc.ok, false);
  assert.equal(wc.verdict, 'PREV_CLOSE_MISSING');
  assert.ok(wc.lines.some((l) => l.includes('PREV_CLOSE_MISSING')));

  // B3: BUILD_UNKNOWN when build_id differs from published digest
  const wrongBuild = await verifyBundle(loadBundle('evidence/valid'), { expectBuildId: '12'.repeat(32) });
  assert.equal(wrongBuild.ok, false);
  assert.ok(wrongBuild.lines.some((l) => l.includes('BUILD_UNKNOWN')));

  // Flaw #4: max_window_ms exceeded -> FAIL
  const over = structuredClone(loadBundle('evidence/valid'));
  over['epoch_open.json'].body.max_window_ms = 100;
  const overRes = await verifyBundle(over);
  assert.equal(overRes.ok, false);
  assert.ok(overRes.lines.some((l) => l.includes('max_window_ms')));

  const omission = await verifyBundle(loadBundle('evidence/omission'));
  assert.equal(omission.ok, false);
  assert.ok(omission.lines.some((l) => l.includes('omission:')));

  const injection = await verifyBundle(loadBundle('evidence/injection'));
  assert.equal(injection.ok, false);
  assert.ok(injection.lines.some((l) => l.includes('injection:')));

  const reordering = await verifyBundle(loadBundle('evidence/reordering'));
  assert.equal(reordering.ok, false);
  assert.ok(reordering.lines.some((l) => l.includes('reordering:')));
});

test('JS verifier detects DUPLICATE_EXECUTION, DEVICE_NOT_ENROLLED, ROLLBACK, and BEACON_MISMATCH', async () => {
  const base = loadBundle('evidence/valid');

  // DUPLICATE_EXECUTION
  const dup = structuredClone(base);
  dup['executed_block.json'].executed_tx_ids = [
    dup['accepted.json'][0].tx_id,
    dup['accepted.json'][0].tx_id,
    dup['accepted.json'][1].tx_id,
    dup['accepted.json'][2].tx_id,
  ];
  const dupRes = await verifyBundle(dup);
  assert.equal(dupRes.ok, false);
  assert.ok(dupRes.lines.some((l) => l.includes('DUPLICATE_EXECUTION')));

  // DEVICE_NOT_ENROLLED
  const wrongDev = await verifyBundle(base, { expectDeviceId: 'ff'.repeat(32) });
  assert.equal(wrongDev.ok, false);
  assert.ok(wrongDev.lines.some((l) => l.includes('DEVICE_NOT_ENROLLED')));

  // ROLLBACK via persistent witness counter
  const rb = await verifyBundle(base, { witnessCounter: 99 });
  assert.equal(rb.ok, false);
  assert.ok(rb.lines.some((l) => l.includes('ROLLBACK')));

  // BEACON_MISMATCH
  const bm = structuredClone(base);
  const badBeacon = new Uint8Array(32).fill(0x55);
  bm['close.json'].body.beacon = Array.from(badBeacon);
  const bmRes = await verifyBundle(bm);
  assert.equal(bmRes.ok, false);
  assert.ok(bmRes.lines.some((l) => l.includes('BEACON_MISMATCH')));
});

test('Flaw #8: pure-JS Ed25519 fallback engine runs automatically and matches WebCrypto across bundles & vectors', async () => {
  const { SMALL_ORDER_HEX_EXPORT } = await Promise.resolve({ SMALL_ORDER_HEX_EXPORT: null });
  void SMALL_ORDER_HEX_EXPORT;
  const { verifyEd25519PureStrict } = await import('./ed25519_pure.mjs');
  const { verifyEd25519Strict } = await import('./glass_verify.mjs');

  const valid = loadBundle('evidence/valid');
  // Fail-closed INCONCLUSIVE only when fallback explicitly disabled
  const origImport = globalThis.crypto.subtle.importKey;
  try {
    globalThis.crypto.subtle.importKey = async () => {
      throw new Error('Ed25519 unsupported');
    };
    const closedRes = await verifyBundle(valid, { allowFallback: false });
    assert.equal(closedRes.ok, false);
    assert.equal(closedRes.verdict, 'INCONCLUSIVE');

    // Automatically falls back to pure-JS RFC 8032 engine when WebCrypto lacks Ed25519!
    const fallbackRes = await verifyBundle(valid);
    assert.equal(fallbackRes.ok, true, fallbackRes.lines.join('\n'));
    assert.ok(fallbackRes.lines.some((l) => l.includes('fallback engine')));
  } finally {
    globalThis.crypto.subtle.importKey = origImport;
  }

  // Edge vectors parity between WebCrypto and pure-JS fallback
  const msg = new TextEncoder().encode('edge-vector-check');
  const pkZero = new Uint8Array(32);
  const pkOrder2NonCanon = asBytes('ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f', 32);
  const badSigHighS = new Uint8Array(64);
  badSigHighS[63] = 0x80;
  for (const pk of [pkZero, pkOrder2NonCanon]) {
    assert.equal(await verifyEd25519Strict(pk, msg, badSigHighS, false), false);
    assert.equal(await verifyEd25519PureStrict(pk, msg, badSigHighS), false);
  }
});

test('JS parity: PQ suite registry checks (unknown 9, downgrade, suite byte flip)', async () => {
  const base = loadBundle('evidence/valid');

  const u9 = structuredClone(base);
  u9['device_public_key.json'].suite_id = 9;
  const r9 = await verifyBundle(u9);
  assert.equal(r9.verdict, 'UNSUPPORTED_SUITE');
  assert.equal(r9.exitCode, 3);

  const dg = await verifyBundle(base, {
    witness: { suites: { [base['device_public_key.json'].device_id]: 2 } },
  });
  assert.equal(dg.verdict, 'SUITE_DOWNGRADE');
  assert.equal(dg.exitCode, 3);

  const flip = structuredClone(base);
  flip['epoch_open.json'].body.suite_id = 2;
  const rFlip = await verifyBundle(flip, {
    suites: { 1: { sig: 'ed25519_strict' }, 2: { sig: 'ed25519_strict' } },
  });
  assert.equal(rFlip.ok, false);
  assert.ok(rFlip.lines.some((l) => l.includes('epoch_open signature INVALID')));
});

test('M1 offline 387B GO1 token + PINNED/NOT PINNED + split verdicts + all-region bit-flip negative controls', async () => {
  const { encodeReceiptTokenB64Url, fingerprintWords } = await import('./glass_verify.mjs');
  const valid = loadBundle('evidence/valid');
  const om = loadBundle('evidence/omission');
  const omittedTxId = om['accepted.json'][1].tx_id;
  const rOmitted = valid.receipts.find(([, r]) => r.body.tx_id === omittedTxId)[1];

  // Legacy 323B (431 chars)
  const raw323 = new Uint8Array(323);
  raw323.set(encodeReceiptFixed(rOmitted.body), 0);
  raw323.set(asBytes(rOmitted.signature, 64), 259);
  const b64url = Buffer.from(raw323).toString('base64url');
  assert.equal(b64url.length, 431);

  const okRes = await verifyStandaloneReceipt(b64url, valid);
  assert.equal(okRes.ok, true);
  assert.ok(okRes.lines.some((l) => l.startsWith('RECEIPT_AUTHENTIC: YES')));
  assert.ok(okRes.lines.some((l) => l.includes('INCLUDED_IN_FINAL_CLOSE: YES') && l.includes('final shuffled pos 2')));
  assert.ok(okRes.lines.some((l) => l.startsWith('PRESENT_IN_EXECUTION: YES')));

  // Flaw #6: Self-contained 387B GO1.<516 chars> token WITHOUT device_public_key.json
  const dev = valid['device_public_key.json'];
  const tok = encodeReceiptTokenB64Url(rOmitted, dev.signing_public_key, dev.encryption_public_key);
  assert.ok(tok.startsWith('GO1.'));
  assert.equal(tok.length, 4 + 516);
  const fp = (await fingerprintWords(asBytes(dev.device_id, 32))).join(' ');

  const notPinned = await verifyStandaloneReceipt(tok, {});
  assert.equal(notPinned.ok, true);
  assert.ok(notPinned.pinStatus.startsWith('NOT PINNED'));

  const pinned = await verifyStandaloneReceipt(tok, {}, { pinnedFingerprint: fp });
  assert.equal(pinned.ok, true);
  assert.ok(pinned.pinStatus.startsWith('PINNED'));

  const wrongPin = await verifyStandaloneReceipt(tok, {}, { pinnedFingerprint: 'abandon abandon abandon abandon abandon abandon abandon about' });
  assert.equal(wrongPin.ok, false);
  assert.ok(wrongPin.pinStatus.startsWith('PIN_MISMATCH'));

  // Flip 1 byte in each of the 4 embedded sections (receipt body, sig, sign_pk, enc_pk) -> FAIL
  const tokBytes = Buffer.from(tok.slice(4), 'base64url');
  for (const offset of [10, 270, 330, 360]) {
    const mutated = Buffer.from(tokBytes);
    mutated[offset] ^= 0x01;
    const mTok = 'GO1.' + mutated.toString('base64url');
    const mRes = await verifyStandaloneReceipt(mTok, {}, { pinnedFingerprint: fp });
    assert.equal(mRes.ok, false, `byte flip at offset ${offset} was not caught`);
  }

  // Dropped from execution (omission fixture omits shuffled pos 2!) -> PRESENT_IN_EXECUTION: NO
  const omittedRes = await verifyStandaloneReceipt(b64url, om);
  assert.equal(omittedRes.ok, false);
  assert.ok(omittedRes.lines.some((l) => l.startsWith('PRESENT_IN_EXECUTION: NO')));

  // Tampered QR string negative control -> RECEIPT_AUTHENTIC: NO
  const tampered = b64url.slice(0, -1) + (b64url.endsWith('A') ? 'B' : 'A');
  const badRes = await verifyStandaloneReceipt(tampered, valid);
  assert.equal(badRes.ok, false);
  assert.ok(badRes.lines.some((l) => l.startsWith('RECEIPT_AUTHENTIC: NO')));

  // Forged accepted.json contradicting signed close.json negative control -> FAIL
  const forgedAcc = structuredClone(valid);
  forgedAcc['accepted.json'][0].tx_id = '00'.repeat(32);
  const forgedRes = await verifyStandaloneReceipt(b64url, forgedAcc);
  assert.equal(forgedRes.ok, false);
  assert.ok(forgedRes.lines.some((l) => l.includes('accepted.json contradicts signed close.json')));
});

test('T6.3 JS verifier handles PostureV1 UNMEASURED zero hash, valid posture, POSTURE_MISMATCH, and POSTURE_UNVERIFIED', async () => {
  const valid = loadBundle('evidence/valid');
  const zeroRes = await verifyBundle(valid);
  assert.equal(zeroRes.ok, true);
  assert.ok(zeroRes.lines.some((l) => l.includes('PLATFORM_POSTURE: UNMEASURED')));

  // Tampered status/open boot_report_hash without posture.json -> POSTURE_UNVERIFIED
  const unv = structuredClone(valid);
  unv['epoch_open.json'].body.boot_report_hash = '11'.repeat(32);
  const unvRes = await verifyBundle(unv);
  assert.equal(unvRes.ok, false);
  assert.ok(unvRes.lines.some((l) => l.includes('POSTURE_UNVERIFIED')));

  // Valid posture object whose SHA-256("GO-POSTURE-v1" || bytes) contradicts epoch_open hash -> POSTURE_MISMATCH
  const mm = structuredClone(valid);
  mm['epoch_open.json'].body.boot_report_hash = '11'.repeat(32);
  mm['posture.json'] = {
    version: 1,
    developer_mode: 1,
    oem_mode: 0,
    paranoid_mode: 0,
    paranoid_mode_dupe: 0,
    possible_attacks: 0,
    boot0_pubkey_fail: 0,
    boot1_pubkey_fail: 0,
    early_boot_count: 14,
    anti_rollback: [1, 1, 1, 1, 1, 0, 0],
    revocations: new Array(12).fill(0),
  };
  const mmRes = await verifyBundle(mm);
  assert.equal(mmRes.ok, false);
  assert.ok(mmRes.lines.some((l) => l.includes('POSTURE_MISMATCH')));
});
