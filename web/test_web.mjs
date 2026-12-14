import assert from 'node:assert/strict';
import fs from 'node:fs';
import test from 'node:test';
import { SimOrderer } from './sim_orderer.mjs';
import { verifyBundle, verifyStandaloneReceipt } from '../verifier/js/glass_verify.mjs';

test('Honesty Machine SimOrderer produces real GO-v2 bundle passing independent glass_verify.mjs', async () => {
  const verdicts = JSON.parse(fs.readFileSync(new URL('./verdicts.json', import.meta.url), 'utf8'));
  for (const code of [
    'PASS', 'OMISSION', 'OMISSION_AT_CLOSE', 'INJECTION', 'REORDERING',
    'DUPLICATE_EXECUTION', 'ROLLBACK', 'EQUIVOCATION', 'PREV_CLOSE_MISSING',
    'SILENCE', 'BUILD_UNKNOWN', 'BEACON_MISMATCH', 'DEVICE_NOT_ENROLLED',
    'STALE_OPEN', 'EARLY_CLOSE', 'LATE_CLOSE', 'UNSUPPORTED_SUITE',
    'SUITE_DOWNGRADE', 'INVALID',
  ]) {
    assert.ok(verdicts[code] && verdicts[code].proves && verdicts[code].doesNotProve, `verdicts.json missing ${code}`);
  }

  const indexHtml = fs.readFileSync(new URL('./index.html', import.meta.url), 'utf8');
  assert.ok(indexHtml.includes('data-screen="problems"'), 'index.html missing Problems tab');
  const appJs = fs.readFileSync(new URL('./app.js', import.meta.url), 'utf8');
  assert.ok(!appJs.includes("qs.get('token')"), 'app.js must not read token from query string');
  assert.ok(appJs.includes('Authorization'), 'app.js must pass bridge token via header');

  const sim = new SimOrderer();
  const info = await sim.init();
  assert.equal(info.mode, 'SIMULATED');

  await sim.openEpoch();
  const r1 = await sim.submitNote('alice', 'first note', 1);
  const r2 = await sim.submitNote('bob', 'second note', 1);
  const r3 = await sim.submitNote('carol', 'third note', 1);
  const { bundle } = await sim.closeEpoch();

  const filesMap = {
    'device_public_key.json': bundle.device_public_key,
    'epoch_open.json': bundle.epoch_open,
    'accepted.json': bundle.accepted,
    'close.json': bundle.close,
    'executed_block.json': { executed_tx_ids: bundle.accepted.map((a) => a.tx_id) },
    receipts: bundle.receipts,
  };
  const passRes = await verifyBundle(filesMap, { expectDeviceId: info.deviceId });
  assert.equal(passRes.ok, true, passRes.lines.join('\n'));

  // Omission check via shared verifier
  const omitMap = structuredClone(filesMap);
  omitMap['executed_block.json'].executed_tx_ids = omitMap['executed_block.json'].executed_tx_ids.filter(
    (id) => id !== r2.stmt.body.tx_id
  );
  const omitRes = await verifyBundle(omitMap, { expectDeviceId: info.deviceId });
  assert.equal(omitRes.ok, false);
  assert.ok(omitRes.lines.some((l) => l.includes('omission:')));

  // Offline 387B GO1 token check from SimOrderer
  assert.ok(r1.token.startsWith('GO1.'));
  const tokRes = await verifyStandaloneReceipt(r1.token, filesMap, { pinnedFingerprint: info.fingerprint });
  assert.equal(tokRes.ok, true, tokRes.lines.join('\n'));
  assert.ok(r3.token.length > 500);
});

test('T4.1: web/app.js renderTicketRow renders XSS payloads as text, never HTML', async () => {
  const fs = await import('node:fs');
  const vm = await import('node:vm');
  const src = fs.readFileSync(new URL('./app.js', import.meta.url), 'utf8');
  // Extract renderTicketRow function
  const start = src.indexOf('function renderTicketRow');
  const end = src.indexOf('\nasync function doOpenEpoch', start);
  const fnSrc = src.slice(start, end);

  const makeEl = (tag) => {
    const el = {
      tagName: tag.toUpperCase(),
      children: [],
      style: {},
      className: '',
      _text: '',
      set innerHTML(_v) { throw new Error('innerHTML must not be used in renderTicketRow'); },
      set textContent(v) { this._text = String(v); },
      get textContent() {
        return this._text + this.children.map((c) => c.textContent).join('');
      },
      appendChild(c) { this.children.push(c); },
    };
    return el;
  };
  const ctx = {
    document: {
      createElement: makeEl,
      createTextNode: (t) => ({ tagName: '#text', children: [], textContent: String(t) }),
    },
  };
  vm.runInNewContext(fnSrc, ctx);

  const row = ctx.renderTicketRow(1, '"><script>alert(1)</script>', '<img src=x onerror=alert(1)>', 'abcd1234', 1);
  const allTags = [];
  const walk = (n) => {
    allTags.push(n.tagName);
    for (const c of n.children || []) walk(c);
  };
  walk(row);
  assert.ok(!allTags.includes('IMG'), 'XSS <img> element must not be created');
  assert.ok(!allTags.includes('SCRIPT'), 'XSS <script> element must not be created');
  assert.ok(row.textContent.includes('<img src=x onerror=alert(1)>'));
  assert.ok(row.textContent.includes('"><script>alert(1)</script>'));
});

test('T8: web Guided Run tab & renderLedgerRow render ledger.json safely with L17 posture banner', async () => {
  const vm = await import('node:vm');
  const html = fs.readFileSync(new URL('./index.html', import.meta.url), 'utf8');
  assert.ok(html.includes('data-screen="guided"'), 'index.html missing Guided Run tab');
  assert.ok(html.includes('guided-posture-banner'), 'index.html missing posture banner');
  assert.ok(html.includes('self-reported; a reflashed device can omit or lie'));

  const src = fs.readFileSync(new URL('./app.js', import.meta.url), 'utf8');
  const start = src.indexOf('function renderLedgerRow');
  const end = src.indexOf('\nasync function initGuidedRun', start);
  const fnSrc = src.slice(start, end);
  const makeEl = (tag) => ({
    tagName: tag.toUpperCase(),
    children: [],
    style: {},
    className: '',
    _text: '',
    set innerHTML(_v) { throw new Error('innerHTML forbidden in renderLedgerRow'); },
    set textContent(v) { this._text = String(v); },
    get textContent() { return this._text + this.children.map((c) => c.textContent).join(''); },
    appendChild(c) { this.children.push(c); },
  });
  const ctx = { document: { createElement: makeEl } };
  vm.runInNewContext(fnSrc, ctx);
  const row = ctx.renderLedgerRow('C-F', 'HOST/EMU-TESTED', '<script>evil</script>');
  assert.ok(row.textContent.includes('<script>evil</script>'));
  assert.equal(row.children.some((c) => c.tagName === 'SCRIPT'), false);
});
