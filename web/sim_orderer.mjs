// In-browser SIMULATED Glass Order state machine (Honesty Machine UI).
// Clearly labeled SIMULATED; produces real GO-v2 fixed-binary signed artifacts
// verified independently by ../verifier/js/glass_verify.mjs (no shortcuts).

import {
  ACTION_POST_MESSAGE,
  MAX_INTENTS_PER_EPOCH,
  MAX_MESSAGE_SIZE,
  ORDERING_RULE_V2,
  PLAINTEXT_INTENT_SIZE,
  PROTOCOL_VERSION,
  SIGNED_BODY_LEN,
  SUITE_ID,
  VALIDITY_RULE_V2,
  bytesToHex,
  encodeEpochCloseFixed,
  encodeEpochOpenFixed,
  encodeReceiptFixed,
  encodeReceiptTokenB64Url,
  encodeStatusFixed,
  fingerprintWords,
  hexToBytes,
  sha256Tagged,
} from '../verifier/js/glass_verify.mjs';
import {
  deriveEd25519PublicPure,
  signEd25519Pure,
} from '../verifier/js/ed25519_pure.mjs';

const enc = new TextEncoder();

function u64be(n) {
  const b = new Uint8Array(8);
  new DataView(b.buffer).setBigUint64(0, BigInt(n), false);
  return b;
}

function randomBytes32() {
  const b = new Uint8Array(32);
  globalThis.crypto.getRandomValues(b);
  return b;
}

export class SimOrderer {
  constructor() {
    // Ephemeral per-browser session seed (SIMULATED only; never hardcoded device secret)
    this.signSeed = randomBytes32();
    this.encPk = randomBytes32();
    this.signPk = null;
    this.deviceId = null;
    this.fingerprint = '';
    this.validityRuleHash = null;
    this.orderingRuleHash = null;
    this.buildId = null;
    this.bootReportHash = null;

    this.epoch = 0;
    this.state = 'Idle';
    this.counter = 0;
    this.prevCloseHash = '00'.repeat(32);
    this.openedAtMs = 0;
    this.minWindowMs = 0; // Immediate UI interaction in simulated demo; min_window proven in Rust/firmware tests
    this.maxWindowMs = 300000;
    this.beacon = new Uint8Array(32);
    this.beaconCommit = '00'.repeat(32);
    this.root = new Uint8Array(32);
    this.accepted = [];
    this.receipts = []; // [{ name, stmt, token, user, message }]
    this.epochsHistory = {}; // epoch -> bundle
    this.seenNonces = new Set();
    this.seenTxIds = new Set();
    this.capacityBudget = 82; // Exact 2-epoch RRAM budget: 64 + 18 across 1390 slots
  }

  async init() {
    this.signPk = await deriveEd25519PublicPure(this.signSeed);
    this.deviceId = await sha256Tagged(
      'GO-DEVICE-v1',
      this.signPk,
      this.encPk,
      new Uint8Array([SUITE_ID])
    );
    this.fingerprint = (await fingerprintWords(this.deviceId)).join(' ');
    this.validityRuleHash = await sha256Tagged('GO-RULE-v1', VALIDITY_RULE_V2);
    this.orderingRuleHash = await sha256Tagged('GO-RULE-v1', ORDERING_RULE_V2);
    this.buildId = await sha256Tagged('GO-SIM-BUILD', enc.encode('web-sim-v0.2'));
    this.bootReportHash = new Uint8Array(32); // UNMEASURED in browser sim (L17/T6.2)
    return this.info();
  }

  devicePublicKeyJson() {
    return {
      device_id: bytesToHex(this.deviceId),
      fingerprint: this.fingerprint,
      signing_public_key: bytesToHex(this.signPk),
      encryption_public_key: bytesToHex(this.encPk),
      suite_id: SUITE_ID,
    };
  }

  async info() {
    return {
      mode: 'SIMULATED',
      readOnly: false,
      enrolled: true,
      deviceId: bytesToHex(this.deviceId),
      fingerprint: this.fingerprint,
      remainingTotalBudget: this.capacityBudget,
    };
  }

  async _sign(domainTag, fixedBytes) {
    const dig = await sha256Tagged(domainTag, fixedBytes);
    const sig = await signEd25519Pure(this.signSeed, dig);
    return bytesToHex(sig);
  }

  async status() {
    const ch = randomBytes32();
    const body = {
      protocol_version: PROTOCOL_VERSION,
      suite_id: SUITE_ID,
      challenge_nonce: bytesToHex(ch),
      device_id: bytesToHex(this.deviceId),
      epoch: this.epoch,
      state: this.state,
      rollback_detected: false,
      provisioned: true,
      next_sequence: this.accepted.length + 1,
      accepted_count: this.accepted.length,
      transcript_root: bytesToHex(this.root),
      previous_close_hash: this.prevCloseHash,
      counter_value: this.counter,
      counter_mode: 'DevelopmentSimulated',
      beacon_commitment: this.beaconCommit,
      remaining_intent_capacity: Math.min(MAX_INTENTS_PER_EPOCH - this.accepted.length, this.capacityBudget),
      validity_rule_hash: bytesToHex(this.validityRuleHash),
      ordering_rule_hash: bytesToHex(this.orderingRuleHash),
      build_id: bytesToHex(this.buildId),
      boot_report_hash: bytesToHex(this.bootReportHash),
    };
    const sig = await this._sign('GO-STATUS-v2', encodeStatusFixed(body));
    return { body, signature: sig };
  }

  async openEpoch() {
    if (this.state === 'Open') throw new Error('epoch already Open');
    this.epoch += 1;
    this.state = 'Open';
    this.openedAtMs = 1000;
    this.beacon = randomBytes32();
    this.beaconCommit = bytesToHex(await sha256Tagged('GO-BEACON-v2', this.beacon));
    this.root = new Uint8Array(32);
    this.accepted = [];
    this.receipts = [];
    this.seenNonces.clear();
    this.seenTxIds.clear();

    const epochEncPk = await sha256Tagged('GO-EPOCH-ENC-v2', this.encPk, u64be(this.epoch));
    const body = {
      protocol_version: PROTOCOL_VERSION,
      suite_id: SUITE_ID,
      device_id: bytesToHex(this.deviceId),
      epoch: this.epoch,
      previous_close_hash: this.prevCloseHash,
      opening_counter_value: this.counter,
      counter_mode: 'DevelopmentSimulated',
      opened_at_ms: this.openedAtMs,
      min_window_ms: this.minWindowMs,
      max_window_ms: this.maxWindowMs,
      beacon_commitment: this.beaconCommit,
      validity_rule_hash: bytesToHex(this.validityRuleHash),
      ordering_rule_hash: bytesToHex(this.orderingRuleHash),
      build_id: bytesToHex(this.buildId),
      boot_report_hash: bytesToHex(this.bootReportHash),
      encryption_epoch_public_key: bytesToHex(epochEncPk),
    };
    const sig = await this._sign('GO-OPEN-v2', encodeEpochOpenFixed(body));
    this.currentOpen = { body, signature: sig };
    return this.currentOpen;
  }

  async submitNote(user, message, nonce = 1) {
    if (this.state !== 'Open') throw new Error('open an epoch before dropping notes');
    if (this.accepted.length >= MAX_INTENTS_PER_EPOCH || this.capacityBudget === 0) {
      throw new Error('epoch capacity full');
    }
    const msgBytes = enc.encode(message);
    if (msgBytes.length > MAX_MESSAGE_SIZE) throw new Error('note exceeds 64 bytes');

    const userSeed = await sha256Tagged('GO-SIM-USER-v1', enc.encode(user));
    const userPk = await deriveEd25519PublicPure(userSeed);

    const raw = new Uint8Array(PLAINTEXT_INTENT_SIZE);
    raw[0] = PROTOCOL_VERSION;
    raw[1] = ACTION_POST_MESSAGE;
    raw.set(u64be(this.epoch), 2);
    raw.set(userPk, 10);
    raw.set(u64be(nonce), 42);
    raw[50] = msgBytes.length;
    raw.set(msgBytes, 51);
    const userDig = await sha256Tagged('GO-INTENT-SIG-v1', raw.slice(0, SIGNED_BODY_LEN));
    const userSig = await signEd25519Pure(userSeed, userDig);
    raw.set(userSig, SIGNED_BODY_LEN);

    const txId = await sha256Tagged('GO-TXID-v1', await sha256Tagged('GO-TX-v1', raw.slice(0, SIGNED_BODY_LEN)));
    const txIdHex = bytesToHex(txId);
    if (this.seenTxIds.has(txIdHex)) {
      return this.receipts.find((r) => r.stmt.body.tx_id === txIdHex);
    }
    const nKey = `${bytesToHex(userPk)}:${nonce}`;
    if (this.seenNonces.has(nKey)) throw new Error('duplicate sender nonce in epoch');

    const cellHash = await sha256Tagged('GO-SIM-CELL-v2', raw, randomBytes32());
    const seq = this.accepted.length + 1;
    const leaf = await sha256Tagged('GO-LEAF-v1', u64be(this.epoch), u64be(seq), txId, cellHash);
    this.root = await sha256Tagged('GO-ROOT-v1', this.root, leaf);
    this.seenNonces.add(nKey);
    this.seenTxIds.add(txIdHex);
    this.capacityBudget = Math.max(0, this.capacityBudget - 1);

    const row = {
      sequence: seq,
      final_position: null,
      tx_id: txIdHex,
      cell_hash: bytesToHex(cellHash),
      intent_hex: bytesToHex(raw),
      user,
      message,
    };
    this.accepted.push(row);

    const rBody = {
      protocol_version: PROTOCOL_VERSION,
      suite_id: SUITE_ID,
      device_id: bytesToHex(this.deviceId),
      epoch: this.epoch,
      sequence: seq,
      tx_id: txIdHex,
      cell_hash: bytesToHex(cellHash),
      accepted_count: seq,
      transcript_root: bytesToHex(this.root),
      counter_value: this.counter,
      counter_mode: 'DevelopmentSimulated',
      validity_rule_hash: bytesToHex(this.validityRuleHash),
      ordering_rule_hash: bytesToHex(this.orderingRuleHash),
      build_id: bytesToHex(this.buildId),
    };
    const rSig = await this._sign('GO-RECEIPT-v2', encodeReceiptFixed(rBody));
    const stmt = { body: rBody, signature: rSig };
    const token = encodeReceiptTokenB64Url(stmt, bytesToHex(this.signPk), bytesToHex(this.encPk));
    const out = { name: `${String(seq).padStart(4, '0')}.json`, stmt, token, user, message };
    this.receipts.push(out);
    return out;
  }

  async closeEpoch() {
    if (this.state !== 'Open') throw new Error('no open epoch to close');
    this.state = 'Closed';
    const openingCounter = this.counter;
    this.counter += 1;

    const keyed = await Promise.all(
      this.accepted.map(async (row) => ({
        row,
        k: bytesToHex(await sha256Tagged('GO-ORD-v2', this.beacon, hexToBytes(row.tx_id))),
      }))
    );
    keyed.sort((a, b) =>
      a.k < b.k ? -1 : a.k > b.k ? 1 : a.row.tx_id < b.row.tx_id ? -1 : a.row.tx_id > b.row.tx_id ? 1 : 0
    );
    const orderedAccepted = keyed.map((entry, idx) => ({
      ...entry.row,
      final_position: idx + 1,
    }));
    const orderedListHash = await sha256Tagged(
      'GO-ORDER-v2',
      ...orderedAccepted.map((r) => hexToBytes(r.tx_id))
    );

    const closeBody = {
      protocol_version: PROTOCOL_VERSION,
      suite_id: SUITE_ID,
      device_id: bytesToHex(this.deviceId),
      epoch: this.epoch,
      previous_close_hash: this.prevCloseHash,
      opening_counter_value: openingCounter,
      closing_counter_value: this.counter,
      counter_mode: 'DevelopmentSimulated',
      closed_at_ms: this.openedAtMs + 25000,
      beacon: bytesToHex(this.beacon),
      accepted_count: orderedAccepted.length,
      final_transcript_root: bytesToHex(this.root),
      ordered_list_hash: bytesToHex(orderedListHash),
      validity_rule_hash: bytesToHex(this.validityRuleHash),
      ordering_rule_hash: bytesToHex(this.orderingRuleHash),
      build_id: bytesToHex(this.buildId),
    };
    const fixedClose = encodeEpochCloseFixed(closeBody);
    const closeSig = await this._sign('GO-CLOSE-v2', fixedClose);
    const closeStmt = { body: closeBody, signature: closeSig };
    this.prevCloseHash = bytesToHex(await sha256Tagged('GO-CLOSE-HASH-v2', fixedClose));

    const bundle = {
      device_public_key: this.devicePublicKeyJson(),
      epoch_open: this.currentOpen,
      accepted: orderedAccepted.map(({ user: _u, message: _m, ...wire }) => wire),
      _metaAccepted: orderedAccepted,
      receipts: this.receipts.map((r) => [r.name, r.stmt]),
      close: closeStmt,
    };
    this.epochsHistory[this.epoch] = bundle;
    return { close: closeStmt, bundle };
  }

  exportEpoch(epoch = this.epoch) {
    return this.epochsHistory[epoch] || null;
  }
}
