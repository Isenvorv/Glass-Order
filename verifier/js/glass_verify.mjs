// Independent fixed-binary Glass Order v0.2 verifier (Browser + Node WebCrypto + Pure-JS fallback).
// Imports zero firmware or Rust code.

import { verifyEd25519PureStrict } from './ed25519_pure.mjs';

const enc = new TextEncoder();

export const PROTOCOL_VERSION = 2;
export const SUITE_ID = 1;
export const ACTION_POST_MESSAGE = 1;
export const MAX_MESSAGE_SIZE = 64;
export const MAX_INTENTS_PER_EPOCH = 64;
export const PLAINTEXT_INTENT_SIZE = 256;
export const SIGNED_BODY_LEN = 192;
export const COMPACT_RECEIPT_LEN = 259 + 64; // 323 bytes (~431 base64url chars)
export const RECEIPT_TOKEN_LEN = 259 + 64 + 32 + 32; // 387 bytes (GO1. + 516 base64url chars)

export const SUITES = {
  1: { name: 'classical-v1', sig: 'ed25519_strict', pq: false },
};

const ED25519_L = (1n << 252n) + 27742317777372353535851937790883648493n;
const ED25519_P = (1n << 255n) - 19n;

// Complete Curve25519 8-torsion subgroup E[8] + non-canonical x=0 sign-bit encodings (F12).
const SMALL_ORDER_HEX = new Set([
  '0000000000000000000000000000000000000000000000000000000000000000',
  '0000000000000000000000000000000000000000000000000000000000000080',
  '0100000000000000000000000000000000000000000000000000000000000000',
  '0100000000000000000000000000000000000000000000000000000000000080',
  '26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05',
  '26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85',
  'c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a',
  'c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa',
  'ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f',
  'ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff',
]);

const COUNTER_MODE = { Strict: 1, Epoch: 2, DevelopmentSimulated: 3 };
const COUNTER_MODE_REV = { 1: 'Strict', 2: 'Epoch', 3: 'DevelopmentSimulated' };
const EPOCH_STATE_MAP = {
  Uninitialized: 0,
  Idle: 1,
  Open: 2,
  Sealing: 3,
  Closed: 4,
  Full: 5,
  SafeReadOnly: 6,
};

export const VALIDITY_RULE_V2 = enc.encode(
  'GO-VALIDITY-v2:suite=1;canonical=fixed256;epoch=open;action=POST_MESSAGE(1);' +
  'sig=ed25519_strict;nonce=unique_in_epoch;payload<=64;zero_pad=true;dedup=tx_id_body;cap=64'
);
export const ORDERING_RULE_V2 = enc.encode(
  "GO-ORDERING-v2:suite=1;sort_by(sha256('GO-ORD-v2'||beacon||tx_id),tx_id);" +
  'committed_in_open;revealed_in_close;min_window'
);

export function hexToBytes(h) {
  if (!h) return new Uint8Array(0);
  const s = h.startsWith('0x') ? h.slice(2) : h;
  if (s.length % 2 !== 0) throw new Error('odd hex length');
  const out = new Uint8Array(s.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(s.slice(i * 2, i * 2 + 2), 16);
  return out;
}

export function bytesToHex(b) {
  return Array.from(b).map((x) => x.toString(16).padStart(2, '0')).join('');
}

export function asBytes(v, expectedLen = null) {
  const out = Array.isArray(v) ? new Uint8Array(v) : hexToBytes(v);
  if (expectedLen !== null && out.length !== expectedLen) {
    throw new Error(`expected ${expectedLen} bytes, got ${out.length}`);
  }
  return out;
}

function u64be(n) {
  const buf = new Uint8Array(8);
  new DataView(buf.buffer).setBigUint64(0, BigInt(n), false);
  return buf;
}

function readU64BE(buf, off) {
  return Number(new DataView(buf.buffer, buf.byteOffset + off, 8).getBigUint64(0, false));
}

export async function sha256Tagged(tag, ...parts) {
  const tagBytes = typeof tag === 'string' ? enc.encode(tag) : tag;
  const total = tagBytes.length + parts.reduce((a, p) => a + p.length, 0);
  const buf = new Uint8Array(total);
  let off = 0;
  buf.set(tagBytes, off); off += tagBytes.length;
  for (const p of parts) { buf.set(p, off); off += p.length; }
  return new Uint8Array(await globalThis.crypto.subtle.digest('SHA-256', buf));
}

function concat(...chunks) {
  const total = chunks.reduce((a, c) => a + c.length, 0);
  const out = new Uint8Array(total);
  let off = 0;
  for (const c of chunks) { out.set(c, off); off += c.length; }
  return out;
}

export function checkSuite(sid, devId, witness = null, suites = SUITES) {
  if (!(sid in suites)) return 'UNSUPPORTED_SUITE';
  const prev = Number(witness?.suites?.[devId] ?? 0);
  if (sid < prev) return 'SUITE_DOWNGRADE';
  return null;
}

let cachedBip39 = null;
export async function loadBip39Words() {
  if (cachedBip39) return cachedBip39;
  if (typeof process !== 'undefined' && process.versions?.node) {
    const fs = await import('node:fs');
    const url = new URL('../bip39_en.json', import.meta.url);
    cachedBip39 = JSON.parse(fs.readFileSync(url, 'utf8'));
  } else {
    const url = new URL('../bip39_en.json', import.meta.url);
    const resp = await fetch(url);
    cachedBip39 = await resp.json();
  }
  return cachedBip39;
}

export async function fingerprintWords(devIdBytes) {
  const words = await loadBip39Words();
  const out = [];
  for (let wIdx = 0; wIdx < 8; wIdx++) {
    let idx = 0;
    for (let b = 0; b < 11; b++) {
      const bitPos = wIdx * 11 + b;
      const bit = (devIdBytes[bitPos >> 3] >> (7 - (bitPos & 7))) & 1;
      idx = (idx << 1) | bit;
    }
    out.push(words[idx]);
  }
  return out;
}

export function encodeEpochOpenFixed(b) {
  return concat(
    new Uint8Array([Number(b.protocol_version), Number(b.suite_id)]),
    asBytes(b.device_id, 32),
    u64be(b.epoch),
    asBytes(b.previous_close_hash, 32),
    u64be(b.opening_counter_value),
    new Uint8Array([COUNTER_MODE[b.counter_mode]]),
    u64be(b.opened_at_ms),
    u64be(b.min_window_ms),
    u64be(b.max_window_ms),
    asBytes(b.beacon_commitment, 32),
    asBytes(b.validity_rule_hash, 32),
    asBytes(b.ordering_rule_hash, 32),
    asBytes(b.build_id, 32),
    asBytes(b.boot_report_hash, 32),
    asBytes(b.encryption_epoch_public_key, 32)
  );
}

export function encodeReceiptFixed(b) {
  return concat(
    new Uint8Array([Number(b.protocol_version), Number(b.suite_id)]),
    asBytes(b.device_id, 32),
    u64be(b.epoch),
    u64be(b.sequence),
    asBytes(b.tx_id, 32),
    asBytes(b.cell_hash, 32),
    u64be(b.accepted_count),
    asBytes(b.transcript_root, 32),
    u64be(b.counter_value),
    new Uint8Array([COUNTER_MODE[b.counter_mode]]),
    asBytes(b.validity_rule_hash, 32),
    asBytes(b.ordering_rule_hash, 32),
    asBytes(b.build_id, 32)
  );
}

export function encodeReceiptTokenB64Url(rStmt, signingPk, encPk) {
  const bytes = concat(
    encodeReceiptFixed(rStmt.body),
    asBytes(rStmt.signature, 64),
    asBytes(signingPk, 32),
    asBytes(encPk, 32)
  );
  let bin = '';
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return 'GO1.' + btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

export function decodeCompactReceiptB64Url(b64Str) {
  let rawStr = b64Str.trim();
  if (rawStr.startsWith('GO1.')) rawStr = rawStr.slice(4);
  const norm = rawStr.replace(/-/g, '+').replace(/_/g, '/');
  const pad = '='.repeat((4 - (norm.length % 4)) % 4);
  const bin = atob(norm + pad);
  if (bin.length !== COMPACT_RECEIPT_LEN && bin.length !== RECEIPT_TOKEN_LEN) {
    throw new Error(`receipt token must be ${COMPACT_RECEIPT_LEN} or ${RECEIPT_TOKEN_LEN} bytes, got ${bin.length}`);
  }
  const raw = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) raw[i] = bin.charCodeAt(i);
  const cmode = COUNTER_MODE_REV[raw[162]];
  if (!cmode) throw new Error(`invalid counter_mode ${raw[162]}`);
  const out = {
    body: {
      protocol_version: raw[0],
      suite_id: raw[1],
      device_id: bytesToHex(raw.slice(2, 34)),
      epoch: readU64BE(raw, 34),
      sequence: readU64BE(raw, 42),
      tx_id: bytesToHex(raw.slice(50, 82)),
      cell_hash: bytesToHex(raw.slice(82, 114)),
      accepted_count: readU64BE(raw, 114),
      transcript_root: bytesToHex(raw.slice(122, 154)),
      counter_value: readU64BE(raw, 154),
      counter_mode: cmode,
      validity_rule_hash: bytesToHex(raw.slice(163, 195)),
      ordering_rule_hash: bytesToHex(raw.slice(195, 227)),
      build_id: bytesToHex(raw.slice(227, 259)),
    },
    signature: bytesToHex(raw.slice(259, 323)),
  };
  if (raw.length === RECEIPT_TOKEN_LEN) {
    out.signing_public_key = bytesToHex(raw.slice(323, 355));
    out.encryption_public_key = bytesToHex(raw.slice(355, 387));
  }
  return out;
}

export function encodeEpochCloseFixed(b) {
  return concat(
    new Uint8Array([Number(b.protocol_version), Number(b.suite_id)]),
    asBytes(b.device_id, 32),
    u64be(b.epoch),
    asBytes(b.previous_close_hash, 32),
    u64be(b.opening_counter_value),
    u64be(b.closing_counter_value),
    new Uint8Array([COUNTER_MODE[b.counter_mode]]),
    u64be(b.closed_at_ms),
    asBytes(b.beacon, 32),
    u64be(b.accepted_count),
    asBytes(b.final_transcript_root, 32),
    asBytes(b.ordered_list_hash, 32),
    asBytes(b.validity_rule_hash, 32),
    asBytes(b.ordering_rule_hash, 32),
    asBytes(b.build_id, 32)
  );
}

export function encodeStatusFixed(b) {
  return concat(
    new Uint8Array([Number(b.protocol_version ?? PROTOCOL_VERSION), Number(b.suite_id ?? SUITE_ID)]),
    asBytes(b.challenge_nonce, 32),
    asBytes(b.device_id, 32),
    u64be(b.epoch),
    new Uint8Array([EPOCH_STATE_MAP[b.state]]),
    new Uint8Array([b.rollback_detected ? 1 : 0, b.provisioned ? 1 : 0]),
    u64be(b.next_sequence),
    u64be(b.accepted_count),
    asBytes(b.transcript_root, 32),
    asBytes(b.previous_close_hash, 32),
    u64be(b.counter_value),
    new Uint8Array([COUNTER_MODE[b.counter_mode]]),
    asBytes(b.beacon_commitment, 32),
    u64be(b.remaining_intent_capacity),
    asBytes(b.validity_rule_hash, 32),
    asBytes(b.ordering_rule_hash, 32),
    asBytes(b.build_id, 32),
    asBytes(b.boot_report_hash, 32)
  );
}

function isCanonicalY(pt) {
  let y = 0n;
  for (let i = 31; i >= 0; i--) {
    const b = i === 31 ? (pt[i] & 0x7f) : pt[i];
    y = (y << 8n) | BigInt(b);
  }
  return y < ED25519_P;
}

export async function selectEd25519Engine(samplePubkey, opts = {}) {
  if (!opts.forceFallback) {
    try {
      await globalThis.crypto.subtle.importKey('raw', samplePubkey, 'Ed25519', false, ['verify']);
      return { name: 'WebCrypto Ed25519', useFallback: false };
    } catch (err) {
      if (opts.allowFallback === false) {
        throw err;
      }
    }
  }
  return { name: 'fallback engine (pure-JS Ed25519)', useFallback: true };
}

export async function verifyEd25519Strict(pubkeyBytes, message, sigBytes, useFallback = false) {
  if (pubkeyBytes.length !== 32 || sigBytes.length !== 64) return false;
  const rBytes = sigBytes.slice(0, 32);
  if (!isCanonicalY(pubkeyBytes) || !isCanonicalY(rBytes)) return false;
  if (SMALL_ORDER_HEX.has(bytesToHex(pubkeyBytes)) || SMALL_ORDER_HEX.has(bytesToHex(rBytes))) {
    return false;
  }
  let sInt = 0n;
  for (let i = 63; i >= 32; i--) sInt = (sInt << 8n) | BigInt(sigBytes[i]);
  if (sInt >= ED25519_L) return false;
  if (!useFallback) {
    try {
      const key = await globalThis.crypto.subtle.importKey('raw', pubkeyBytes, 'Ed25519', false, ['verify']);
      return await globalThis.crypto.subtle.verify('Ed25519', key, sigBytes, message);
    } catch {
      return verifyEd25519PureStrict(pubkeyBytes, message, sigBytes);
    }
  }
  return verifyEd25519PureStrict(pubkeyBytes, message, sigBytes);
}

export async function verifyStandaloneReceipt(receiptInput, filesMap = {}, opts = {}) {
  const lines = [];
  const suites = opts.suites || SUITES;
  let rStmt;
  try {
    rStmt = typeof receiptInput === 'string'
      ? (receiptInput.trim().startsWith('{') ? JSON.parse(receiptInput) : decodeCompactReceiptB64Url(receiptInput))
      : receiptInput;
  } catch (e) {
    return {
      ok: false,
      verdict: 'FAIL',
      lines: [`RECEIPT_AUTHENTIC: NO (${e.message})`, 'PIN_STATUS: UNKNOWN', 'INCLUDED_IN_FINAL_CLOSE: UNCHECKED', 'PRESENT_IN_EXECUTION: UNCHECKED'],
    };
  }

  const dev = filesMap['device_public_key.json'];
  const tokSpkHex = rStmt.signing_public_key;
  const tokEpkHex = rStmt.encryption_public_key;
  if (!dev && (!tokSpkHex || !tokEpkHex)) {
    return { ok: false, verdict: 'FAIL', lines: ['RECEIPT_AUTHENTIC: NO (missing device_public_key.json or 387-byte GO1 token keys)'] };
  }

  const signPk = tokSpkHex ? hexToBytes(tokSpkHex) : hexToBytes(dev.signing_public_key);
  const encPk = tokEpkHex ? hexToBytes(tokEpkHex) : hexToBytes(dev.encryption_public_key);
  const suiteForDev = Number(rStmt.body?.suite_id ?? dev?.suite_id ?? SUITE_ID);

  let engine;
  try {
    engine = await selectEd25519Engine(signPk, opts);
  } catch (err) {
    return { ok: false, verdict: 'INCONCLUSIVE', lines: [`INCONCLUSIVE WebCrypto Ed25519 unavailable (${err.message})`] };
  }

  const expectedDevId = await sha256Tagged('GO-DEVICE-v1', signPk, encPk, new Uint8Array([suiteForDev]));
  const expectedDevHex = bytesToHex(expectedDevId);
  const rb = rStmt.body;
  const se = checkSuite(Number(rb.suite_id ?? 0), expectedDevHex, opts.witness || null, suites);
  if (se) {
    return { ok: false, verdict: se, exitCode: 3, lines: [`FAIL  ${se}: receipt suite=${rb.suite_id}`] };
  }

  const fp = (await fingerprintWords(expectedDevId)).join(' ');
  const expVRule = bytesToHex(await sha256Tagged('GO-RULE-v1', VALIDITY_RULE_V2));
  const expORule = bytesToHex(await sha256Tagged('GO-RULE-v1', ORDERING_RULE_V2));

  const rDig = await sha256Tagged('GO-RECEIPT-v2', encodeReceiptFixed(rb));
  const sigOk = await verifyEd25519Strict(signPk, rDig, asBytes(rStmt.signature, 64), engine.useFallback);

  let pinnedOk = true;
  let pinLabel = 'NOT PINNED (self-contained token keys; compare 8-word fingerprint against your device!)';
  if (opts.pinnedFingerprint) {
    const normPin = opts.pinnedFingerprint.trim().split(/\s+/).join(' ').toLowerCase();
    if (normPin === fp) {
      pinLabel = `PINNED (matches saved fingerprint [${fp}])`;
    } else {
      pinnedOk = false;
      pinLabel = `PIN_MISMATCH (saved [${normPin}] != token [${fp}])`;
    }
  } else if (opts.expectDeviceId) {
    if (opts.expectDeviceId === expectedDevHex) {
      pinLabel = `PINNED (matches expected device_id ${expectedDevHex.slice(0, 12)}...)`;
    } else {
      pinnedOk = false;
      pinLabel = `PIN_MISMATCH (expected ${opts.expectDeviceId.slice(0, 12)}..., got ${expectedDevHex.slice(0, 12)}...)`;
    }
  } else if (dev && tokSpkHex) {
    if (dev.device_id === expectedDevHex) {
      pinLabel = `PINNED (matches loaded device_public_key.json)`;
    } else {
      pinnedOk = false;
      pinLabel = `PIN_MISMATCH (loaded device_public_key.json != token device)`;
    }
  } else if (dev && !tokSpkHex) {
    pinLabel = 'NOT PINNED (loaded bundle key only; compare 8-word fingerprint against device)';
  }

  const ruleOk =
    Number(rb.protocol_version) === PROTOCOL_VERSION &&
    bytesToHex(asBytes(rb.device_id, 32)) === expectedDevHex &&
    bytesToHex(asBytes(rb.validity_rule_hash, 32)) === expVRule &&
    bytesToHex(asBytes(rb.ordering_rule_hash, 32)) === expORule;

  const authOk = sigOk && pinnedOk && ruleOk;
  lines.push(`VERIFIER_ENGINE: ${engine.name}`);
  lines.push(`DEVICE_FINGERPRINT: [${fp}] (${expectedDevHex.slice(0, 12)}...)`);
  lines.push(`PIN_STATUS: ${pinLabel}`);
  lines.push(`RECEIPT_AUTHENTIC: ${authOk ? 'YES' : 'NO'} (epoch ${rb.epoch}, acceptance seq ${rb.sequence}, tx ${rb.tx_id.slice(0, 12)}...)`);

  const close = filesMap['close.json'];
  const acc = filesMap['accepted.json'];
  const blk = filesMap['executed_block.json'];
  let closeAuthenticated = false;
  let inClose = null;
  if (close) {
    const seC = checkSuite(Number(close.body?.suite_id ?? 0), expectedDevHex, opts.witness || null, suites);
    if (seC) return { ok: false, verdict: seC, exitCode: 3, lines: [`FAIL  ${seC}: close suite=${close.body?.suite_id}`] };
    const closeDig = await sha256Tagged('GO-CLOSE-v2', encodeEpochCloseFixed(close.body));
    const closeSigOk = await verifyEd25519Strict(signPk, closeDig, asBytes(close.signature, 64), engine.useFallback);
    const closeMetaOk =
      bytesToHex(asBytes(close.body.device_id, 32)) === expectedDevHex &&
      Number(close.body.epoch) === Number(rb.epoch) &&
      bytesToHex(asBytes(close.body.validity_rule_hash, 32)) === expVRule &&
      bytesToHex(asBytes(close.body.ordering_rule_hash, 32)) === expORule;
    if (!closeSigOk || !closeMetaOk) {
      lines.push('FAIL  close.json signature or metadata INVALID');
      closeAuthenticated = false;
    } else if (Array.isArray(acc)) {
      const accBytes = acc.map((row) => hexToBytes(row.tx_id));
      const olist = await sha256Tagged('GO-ORDER-v2', ...accBytes);
      if (bytesToHex(olist) !== bytesToHex(asBytes(close.body.ordered_list_hash, 32)) || acc.length !== Number(close.body.accepted_count)) {
        lines.push('FAIL  accepted.json contradicts signed close.json');
      } else {
        closeAuthenticated = true;
      }
    }
  } else if (Array.isArray(acc)) {
    lines.push('UNCHECKED close.json missing (load close.json to authenticate accepted.json)');
  }

  if (Array.isArray(acc) && (!close || closeAuthenticated)) {
    const row = acc.find((x) => x.tx_id === rb.tx_id);
    if (row) {
      inClose = true;
      const finalPos = row.final_position ?? (acc.indexOf(row) + 1);
      lines.push(`INCLUDED_IN_FINAL_CLOSE: YES (acceptance seq ${row.sequence}, final shuffled pos ${finalPos})`);
    } else {
      inClose = false;
      lines.push(`INCLUDED_IN_FINAL_CLOSE: NO — OMISSION_AT_CLOSE`);
    }
  } else if (Array.isArray(acc)) {
    inClose = false;
    lines.push('INCLUDED_IN_FINAL_CLOSE: NO (close.json validation failed)');
  } else {
    lines.push('INCLUDED_IN_FINAL_CLOSE: UNCHECKED (load accepted.json and close.json to check)');
  }

  let inExec = null;
  if (blk && Array.isArray(blk.executed_tx_ids)) {
    inExec = blk.executed_tx_ids.includes(rb.tx_id);
    lines.push(`PRESENT_IN_EXECUTION: ${inExec ? 'YES' : 'NO (OMITTED FROM EXECUTION)'}`);
  } else {
    lines.push('PRESENT_IN_EXECUTION: UNCHECKED (load executed_block.json to check)');
  }

  const ok = authOk && (!close || closeAuthenticated) && (inClose !== false) && (inExec !== false);
  return { ok, verdict: ok ? 'PASS' : 'FAIL', fingerprint: fp, deviceId: expectedDevHex, pinStatus: pinLabel, lines };
}

export async function verifyBundle(filesMap, opts = {}) {
  try {
    return await verifyBundleInner(filesMap, opts);
  } catch (err) {
    return {
      ok: false,
      verdict: 'INCONCLUSIVE',
      exitCode: 1,
      lines: [`INCONCLUSIVE hostile/malformed bundle input (${err?.message || err})`],
    };
  }
}

async function verifyBundleInner(filesMap, opts = {}) {
  const lines = [];
  let ok = true;
  const pass = (m) => lines.push(`PASS  ${m}`);
  const fail = (m) => { ok = false; lines.push(`FAIL  ${m}`); };
  const suites = opts.suites || SUITES;
  const witness = opts.witness || null;

  const dev = filesMap['device_public_key.json'];
  const open = filesMap['epoch_open.json'];
  const acc = filesMap['accepted.json'];
  const close = filesMap['close.json'];
  const blk = filesMap['executed_block.json'];
  const status = filesMap['status.json'];
  const receipts = filesMap['receipts'] || [];

  if (!dev || typeof dev !== 'object' || Array.isArray(dev) || !open || typeof open !== 'object' || Array.isArray(open)) {
    return { ok: false, verdict: 'FAIL', exitCode: 1, lines: ['FAIL  missing required bundle files (device_public_key.json / epoch_open.json)'] };
  }
  if (typeof dev.signing_public_key !== 'string' || typeof dev.encryption_public_key !== 'string' || typeof dev.device_id !== 'string') {
    return { ok: false, verdict: 'INCONCLUSIVE', exitCode: 1, lines: ['INCONCLUSIVE malformed device_public_key.json fields'] };
  }

  const signPk = hexToBytes(dev.signing_public_key);
  let engine;
  try {
    engine = await selectEd25519Engine(signPk, opts);
  } catch (err) {
    return {
      ok: false,
      verdict: 'INCONCLUSIVE',
      exitCode: 1,
      lines: [`INCONCLUSIVE WebCrypto Ed25519 unavailable (${err.message}); failing closed`],
    };
  }
  lines.push(`INFO  verifier engine: ${engine.name}`);

  if (!close) {
    const opEpoch = Number(open.body?.epoch ?? 0);
    const prevHex = bytesToHex(asBytes(open.body?.previous_close_hash ?? '00'.repeat(32), 32));
    if (opEpoch > 1 && prevHex !== '00'.repeat(32) && !opts.prevClose) {
      return {
        ok: false,
        verdict: 'PREV_CLOSE_MISSING',
        exitCode: 1,
        lines: [...lines, `FAIL  PREV_CLOSE_MISSING (unattributable): epoch ${opEpoch} opens referencing close (${prevHex.slice(0, 12)}...), which is missing or withheld`],
      };
    }
    return { ok: false, verdict: 'PREV_CLOSE_MISSING', exitCode: 1, lines: [...lines, 'FAIL  INCOMPLETE / PREV_CLOSE_MISSING: missing close.json'] };
  }
  if (!acc) {
    return { ok: false, verdict: 'FAIL', exitCode: 1, lines: [...lines, 'FAIL  missing required accepted.json'] };
  }

  const devSuite = Number(dev.suite_id ?? 0);
  const seDev = checkSuite(devSuite, dev.device_id, witness, suites);
  if (seDev) return { ok: false, verdict: seDev, exitCode: 3, lines: [`FAIL  ${seDev}: device suite=${devSuite}`] };

  for (const [label, st] of [['epoch_open', open], ['epoch_close', close]]) {
    const se = checkSuite(Number(st.body.suite_id ?? 0), dev.device_id, witness, suites);
    if (se) return { ok: false, verdict: se, exitCode: 3, lines: [`FAIL  ${se}: ${label} suite=${st.body.suite_id}`] };
  }
  if (status) {
    const seSt = checkSuite(Number(status.body?.suite_id ?? SUITE_ID), dev.device_id, witness, suites);
    if (seSt) return { ok: false, verdict: seSt, exitCode: 3, lines: [`FAIL  ${seSt}: status suite=${status.body?.suite_id}`] };
  }

  const expectedDevId = await sha256Tagged('GO-DEVICE-v1', signPk, hexToBytes(dev.encryption_public_key), new Uint8Array([devSuite]));
  const expectedDevHex = bytesToHex(expectedDevId);
  if (expectedDevHex === dev.device_id) pass('device_id matches enrolled public keys');
  else fail('device_id mismatch');

  if (dev.fingerprint) {
    const expWords = (await fingerprintWords(expectedDevId)).join(' ');
    if (dev.fingerprint !== expWords) fail(`fingerprint mismatch: expected [${expWords}], got [${dev.fingerprint}]`);
  }

  if (opts.expectDeviceId) {
    if (dev.device_id !== opts.expectDeviceId) fail(`DEVICE_NOT_ENROLLED: expected ${opts.expectDeviceId}, got ${dev.device_id}`);
  } else {
    lines.push('UNCHECKED device_id not pinned (pass expectDeviceId)');
  }

  if (status) {
    const stDig = await sha256Tagged('GO-STATUS-v2', encodeStatusFixed(status.body));
    const stSigOk = await verifyEd25519Strict(signPk, stDig, asBytes(status.signature, 64), engine.useFallback);
    if (!stSigOk) fail('status.json signature INVALID');
    else if (status.body?.rollback_detected || status.body?.state === 'SafeReadOnly') {
      fail('ROLLBACK: signed status.json reports SafeReadOnly / rollback_detected=true');
    }
  }

  const openDig = await sha256Tagged('GO-OPEN-v2', encodeEpochOpenFixed(open.body));
  if (await verifyEd25519Strict(signPk, openDig, asBytes(open.signature, 64), engine.useFallback)) pass('epoch_open fixed-binary signature valid');
  else fail('epoch_open signature INVALID');

  const closeDig = await sha256Tagged('GO-CLOSE-v2', encodeEpochCloseFixed(close.body));
  if (await verifyEd25519Strict(signPk, closeDig, asBytes(close.signature, 64), engine.useFallback)) pass('epoch_close fixed-binary signature valid');
  else fail('epoch_close signature INVALID');

  const ob = open.body, cb = close.body;
  const epoch = Number(cb.epoch);
  if (
    Number(ob.epoch) !== epoch ||
    Number(ob.protocol_version) !== PROTOCOL_VERSION ||
    Number(cb.protocol_version) !== PROTOCOL_VERSION ||
    Number(ob.suite_id) !== devSuite ||
    Number(cb.suite_id) !== devSuite ||
    bytesToHex(asBytes(ob.device_id, 32)) !== expectedDevHex ||
    bytesToHex(asBytes(cb.device_id, 32)) !== expectedDevHex ||
    bytesToHex(asBytes(ob.previous_close_hash, 32)) !== bytesToHex(asBytes(cb.previous_close_hash, 32)) ||
    BigInt(ob.opening_counter_value) !== BigInt(cb.opening_counter_value) ||
    ob.counter_mode !== cb.counter_mode ||
    bytesToHex(asBytes(ob.build_id, 32)) !== bytesToHex(asBytes(cb.build_id, 32))
  ) {
    fail('epoch_open / epoch_close metadata mismatch');
  }

  const expVRule = bytesToHex(await sha256Tagged('GO-RULE-v1', VALIDITY_RULE_V2));
  const expORule = bytesToHex(await sha256Tagged('GO-RULE-v1', ORDERING_RULE_V2));
  if (
    bytesToHex(asBytes(ob.validity_rule_hash, 32)) === expVRule &&
    bytesToHex(asBytes(ob.ordering_rule_hash, 32)) === expORule &&
    bytesToHex(asBytes(cb.validity_rule_hash, 32)) === expVRule &&
    bytesToHex(asBytes(cb.ordering_rule_hash, 32)) === expORule
  ) pass('rule hashes match published v0.2 specification (suite=1 bound)');
  else fail('rule hash mismatch');

  if (opts.expectBuildId) {
    const expBid = bytesToHex(asBytes(opts.expectBuildId, 32));
    if (bytesToHex(asBytes(ob.build_id, 32)) !== expBid || bytesToHex(asBytes(cb.build_id, 32)) !== expBid) {
      fail(`BUILD_UNKNOWN: bundle build_id != published ${expBid.slice(0, 12)}...`);
    } else {
      lines.push(`INFO  SELF-REPORTED build_id matches published digest (${expBid.slice(0, 12)}..., not hardware-attested)`);
    }
  } else {
    lines.push('UNCHECKED build_id not pinned (pass expectBuildId)');
  }

  // T6.2 / L17 Posture confession check
  const openBrh = bytesToHex(asBytes(ob.boot_report_hash ?? '00'.repeat(32), 32));
  if (status && status.body?.boot_report_hash !== undefined) {
    const stBrh = bytesToHex(asBytes(status.body.boot_report_hash, 32));
    if (stBrh !== openBrh) {
      fail('POSTURE_MISMATCH: status.json boot_report_hash contradicts epoch_open.json');
    }
  }
  const posture = filesMap['posture.json'];
  if (openBrh === '00'.repeat(32)) {
    if (posture) {
      fail('POSTURE_MISMATCH: posture.json present while boot_report_hash is zero');
    } else {
      lines.push('PLATFORM_POSTURE: UNMEASURED (legacy/S_RC build — self-reported; a reflashed device can omit or lie)');
    }
  } else if (!posture || typeof posture !== 'object') {
    fail('POSTURE_UNVERIFIED: nonzero boot_report_hash without posture.json (self-reported; a reflashed device can omit or lie)');
  } else {
    if (!Array.isArray(posture.anti_rollback) || posture.anti_rollback.length !== 7 || !Array.isArray(posture.revocations) || posture.revocations.length !== 12) {
      throw new Error('posture.json array lengths must be anti_rollback=7, revocations=12');
    }
    const pBuf = new Uint8Array(109);
    const dv = new DataView(pBuf.buffer);
    pBuf[0] = Number(posture.version) & 0xFF;
    let off = 1;
    for (const k of ['developer_mode', 'oem_mode', 'paranoid_mode', 'paranoid_mode_dupe', 'possible_attacks', 'boot0_pubkey_fail', 'boot1_pubkey_fail', 'early_boot_count']) {
      dv.setUint32(off, Number(posture[k]) >>> 0, false);
      off += 4;
    }
    for (const w of posture.anti_rollback) {
      dv.setUint32(off, Number(w) >>> 0, false);
      off += 4;
    }
    for (const w of posture.revocations) {
      dv.setUint32(off, Number(w) >>> 0, false);
      off += 4;
    }
    const prefix = new TextEncoder().encode('GO-POSTURE-v1');
    const preimage = new Uint8Array(prefix.length + pBuf.length);
    preimage.set(prefix, 0);
    preimage.set(pBuf, prefix.length);
    const recomputedHex = bytesToHex(new Uint8Array(await globalThis.crypto.subtle.digest('SHA-256', preimage)));
    if (recomputedHex !== openBrh) {
      fail(`POSTURE_MISMATCH: posture.json digest ${recomputedHex.slice(0, 12)}... != boot_report_hash ${openBrh.slice(0, 12)}...`);
    } else {
      const modeStr = Number(posture.developer_mode) !== 0
        ? 'DEVELOPER MODE: anyone with USB can replace this firmware'
        : 'LOCKED BOOT MODE';
      lines.push(`PLATFORM_POSTURE: ${modeStr} (self-reported; a reflashed device can omit or lie)`);
    }
  }

  if (opts.prevClose) {
    const sePrev = checkSuite(Number(opts.prevClose.body?.suite_id ?? 0), dev.device_id, witness, suites);
    if (sePrev) return { ok: false, verdict: sePrev, exitCode: 3, lines: [`FAIL  ${sePrev}: prev_close suite=${opts.prevClose.body?.suite_id}`] };
    const prevDig = await sha256Tagged('GO-CLOSE-v2', encodeEpochCloseFixed(opts.prevClose.body));
    if (!(await verifyEd25519Strict(signPk, prevDig, asBytes(opts.prevClose.signature, 64)))) {
      fail('previous close signature INVALID');
    } else {
      const expPrevHash = bytesToHex(await sha256Tagged('GO-CLOSE-HASH-v2', encodeEpochCloseFixed(opts.prevClose.body)));
      if (bytesToHex(asBytes(cb.previous_close_hash, 32)) !== expPrevHash || epoch !== Number(opts.prevClose.body.epoch) + 1) {
        fail('previous_close_hash chain mismatch');
      } else {
        pass('previous_close_hash chains cleanly to prior EpochClose');
      }
    }
  } else if (epoch === 1 && bytesToHex(asBytes(cb.previous_close_hash, 32)) !== '00'.repeat(32)) {
    fail('epoch 1 previous_close_hash must be zero');
  } else if (epoch > 1) {
    lines.push('UNCHECKED previous close chaining (pass prevClose)');
  }

  const beacon = asBytes(cb.beacon, 32);
  const bCommit = await sha256Tagged('GO-BEACON-v2', beacon);
  if (bytesToHex(bCommit) === bytesToHex(asBytes(ob.beacon_commitment, 32))) pass('close beacon matches open beacon_commitment');
  else fail('BEACON_MISMATCH: close beacon contradicts open beacon_commitment');

  const elapsed = BigInt(cb.closed_at_ms) - BigInt(ob.opened_at_ms);
  if (BigInt(cb.closed_at_ms) < BigInt(ob.opened_at_ms) || elapsed < BigInt(ob.min_window_ms)) {
    fail('epoch closed before min_window_ms');
  }
  if (ob.max_window_ms !== undefined && elapsed > BigInt(ob.max_window_ms)) {
    fail('epoch closed after max_window_ms');
  }

  const openCtr = BigInt(cb.opening_counter_value);
  const closeCtr = BigInt(cb.closing_counter_value);
  if (closeCtr < openCtr) fail('ROLLBACK: closing_counter_value < opening_counter_value');
  if (cb.counter_mode === 'Epoch' && closeCtr !== openCtr + 1n) fail('ROLLBACK: Epoch counter mismatch');
  let wCtr = opts.witnessCounter !== undefined ? BigInt(opts.witnessCounter) : null;
  if (witness?.counters?.[dev.device_id] !== undefined) {
    const fc = BigInt(witness.counters[dev.device_id]);
    wCtr = wCtr === null || fc > wCtr ? fc : wCtr;
  }
  if (wCtr !== null) {
    if (wCtr > closeCtr) fail(`ROLLBACK: persistent witness counter (${wCtr}) ahead of close (${closeCtr})`);
  } else {
    lines.push('UNCHECKED persisted witness state (pass witness)');
  }

  if (acc.length > MAX_INTENTS_PER_EPOCH) fail('accepted exceeds MAX_INTENTS_PER_EPOCH');
  if (acc.length !== Number(cb.accepted_count)) fail('accepted count mismatch');

  const bySeq = [...acc].sort((a, b) => Number(a.sequence) - Number(b.sequence));
  let root = new Uint8Array(32);
  const rootsBySeq = new Map();
  const txBySeq = new Map();
  const seenNonces = new Set();
  const seenTxIds = new Set();
  let seqOk = true;

  for (let i = 0; i < bySeq.length; i++) {
    const seq = i + 1;
    const entry = bySeq[i];
    if (Number(entry.sequence) !== seq) { fail(`sequence gap at ${seq}`); seqOk = false; }
    const raw = hexToBytes(entry.intent_hex);
    if (raw.length !== PLAINTEXT_INTENT_SIZE || raw[0] !== PROTOCOL_VERSION || raw[1] !== ACTION_POST_MESSAGE) {
      fail(`intent seq ${seq} malformed header`); continue;
    }
    const iEpoch = new DataView(raw.buffer, raw.byteOffset, raw.byteLength).getBigUint64(2, false);
    if (iEpoch !== BigInt(epoch)) fail(`intent seq ${seq} epoch mismatch`);
    const plen = raw[50];
    if (plen > MAX_MESSAGE_SIZE || raw.slice(51 + plen, 192).some((b) => b !== 0)) {
      fail(`intent seq ${seq} invalid payload or padding`);
    }
    const userDig = await sha256Tagged('GO-INTENT-SIG-v1', raw.slice(0, SIGNED_BODY_LEN));
    if (!(await verifyEd25519Strict(raw.slice(10, 42), userDig, raw.slice(192, 256), engine.useFallback))) {
      fail(`intent seq ${seq} invalid user Ed25519 strict signature`);
    }
    const txId = await sha256Tagged('GO-TXID-v1', await sha256Tagged('GO-TX-v1', raw.slice(0, SIGNED_BODY_LEN)));
    const txIdHex = bytesToHex(txId);
    if (txIdHex !== entry.tx_id) fail(`tx_id mismatch at seq ${seq}`);
    if (seenTxIds.has(txIdHex)) fail(`duplicate tx_id in accepted.json at seq ${seq}`);
    seenTxIds.add(txIdHex);
    const nonceKey = bytesToHex(raw.slice(10, 50));
    if (seenNonces.has(nonceKey)) fail(`duplicate sender nonce at seq ${seq}`);
    seenNonces.add(nonceKey);

    const ch = hexToBytes(entry.cell_hash);
    const leaf = await sha256Tagged('GO-LEAF-v1', u64be(epoch), u64be(seq), txId, ch);
    root = await sha256Tagged('GO-ROOT-v1', root, leaf);
    rootsBySeq.set(seq, bytesToHex(root));
    txBySeq.set(seq, { txIdHex: bytesToHex(txId), cellHashHex: bytesToHex(ch) });
  }
  if (seqOk && bySeq.length === Number(cb.accepted_count)) pass(`accepted sequence is gapless: 1..${acc.length}`);

  if (bytesToHex(root) === bytesToHex(asBytes(cb.final_transcript_root, 32))) pass('transcript root matches signed close');
  else fail('final_transcript_root mismatch');

  const keyed = await Promise.all(
    bySeq.map(async (row) => ({
      row,
      k: bytesToHex(await sha256Tagged('GO-ORD-v2', beacon, hexToBytes(row.tx_id))),
    }))
  );
  keyed.sort((a, b) => (a.k < b.k ? -1 : a.k > b.k ? 1 : a.row.tx_id < b.row.tx_id ? -1 : a.row.tx_id > b.row.tx_id ? 1 : 0));

  const orderedTxBytes = [];
  let orderOk = true;
  for (let i = 0; i < acc.length; i++) {
    if (acc[i].tx_id !== keyed[i].row.tx_id || Number(acc[i].final_position ?? i + 1) !== i + 1) {
      fail(`beacon-sorted final_position ${i + 1} mismatch`);
      orderOk = false;
    }
    orderedTxBytes.push(hexToBytes(acc[i].tx_id));
  }
  const olist = await sha256Tagged('GO-ORDER-v2', ...orderedTxBytes);
  if (orderOk && bytesToHex(olist) === bytesToHex(asBytes(cb.ordered_list_hash, 32))) pass('beacon-sorted ordered list hash matches signed close');
  else fail('ordered_list_hash mismatch');

  if (receipts.length > 0) {
    let rOk = receipts.length === bySeq.length;
    if (!rOk) fail(`receipt count ${receipts.length} != accepted count ${bySeq.length}`);
    const seenSeqs = new Set();
    for (const [name, rStmt] of receipts) {
      const rb = rStmt.body;
      const seR = checkSuite(Number(rb.suite_id ?? 0), dev.device_id, witness, suites);
      if (seR) return { ok: false, verdict: seR, exitCode: 3, lines: [`FAIL  ${seR}: receipt ${name} suite=${rb.suite_id}`] };
      const rDig = await sha256Tagged('GO-RECEIPT-v2', encodeReceiptFixed(rb));
      const sigOk = await verifyEd25519Strict(signPk, rDig, asBytes(rStmt.signature, 64), engine.useFallback);
      const seq = Number(rb.sequence);
      const exp = txBySeq.get(seq);
      const fieldsOk = exp &&
        !seenSeqs.has(seq) &&
        Number(rb.protocol_version) === PROTOCOL_VERSION &&
        Number(rb.suite_id) === devSuite &&
        bytesToHex(asBytes(rb.device_id, 32)) === expectedDevHex &&
        Number(rb.epoch) === epoch &&
        Number(rb.accepted_count) === seq &&
        bytesToHex(asBytes(rb.tx_id, 32)) === exp.txIdHex &&
        bytesToHex(asBytes(rb.cell_hash, 32)) === exp.cellHashHex &&
        bytesToHex(asBytes(rb.transcript_root, 32)) === rootsBySeq.get(seq) &&
        rb.counter_mode === cb.counter_mode &&
        BigInt(rb.counter_value) >= openCtr &&
        BigInt(rb.counter_value) <= closeCtr &&
        bytesToHex(asBytes(rb.validity_rule_hash, 32)) === expVRule &&
        bytesToHex(asBytes(rb.ordering_rule_hash, 32)) === expORule &&
        bytesToHex(asBytes(rb.build_id, 32)) === bytesToHex(asBytes(cb.build_id, 32));
      seenSeqs.add(seq);
      if (!sigOk || !fieldsOk) { fail(`receipt ${name} invalid`); rOk = false; }
    }
    if (rOk) pass(`verified ${receipts.length} receipts (sigs + roots + rules + counts)`);
  }

  if (blk) {
    const accHex = acc.map((r) => r.tx_id);
    const execHex = blk.executed_tx_ids;
    const accSet = new Set(accHex), execSet = new Set(execHex);
    if (execSet.size !== execHex.length) fail('DUPLICATE_EXECUTION: executed block contains duplicate tx_id');
    for (let i = 0; i < accHex.length; i++) {
      if (!execSet.has(accHex[i])) fail(`omission: accepted pos ${i + 1} (${accHex[i].slice(0, 12)}...) missing`);
    }
    for (const t of execHex) {
      if (!accSet.has(t)) fail(`injection: executed tx ${t.slice(0, 12)}... not in accepted order`);
    }
    if (JSON.stringify(accHex) === JSON.stringify(execHex)) pass('executed block matches beacon-sorted accepted order exactly');
    else if (execSet.size === execHex.length && accSet.size === execSet.size && [...accSet].every((x) => execSet.has(x))) {
      fail('reordering: executed order contradicts accepted order');
    }
  }

  lines.push('', 'NOT PROVEN  physical die genuineness', 'NOT PROVEN  pre-acceptance packet drops', 'NOT PROVEN  operator downtime motive', 'NOT COVERED arbitrary EVM validity');
  return { ok, verdict: ok ? 'PASS' : 'FAIL', exitCode: ok ? 0 : 1, lines };
}
