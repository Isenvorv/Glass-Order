import assert from 'node:assert/strict';
import fs from 'node:fs';
import test from 'node:test';
import vm from 'node:vm';
import { SimOrderer } from './sim_orderer.mjs';
import { verifyBundle, verifyStandaloneReceipt } from '../verifier/js/glass_verify.mjs';

const read = (rel) => fs.readFileSync(new URL(rel, import.meta.url), 'utf8');
const INDEX = read('./index.html');
const APP = read('./app.js');
const CSS = read('./styles.css');

function region(source, name) {
  const start = source.indexOf(`// #region ${name}`);
  const end = source.indexOf(`// #endregion ${name}`);
  assert.ok(start >= 0, `missing #region ${name}`);
  assert.ok(end > start, `missing #endregion ${name}`);
  return source.slice(start, end);
}

function loadRegion(name, globals = {}) {
  const ctx = vm.createContext({ ...globals });
  vm.runInContext(region(APP, name), ctx);
  return ctx;
}

/* ------------------------------------------------------------------ */
/* existing end-to-end simulation coverage                             */
/* ------------------------------------------------------------------ */

test('SimOrderer produces a real GO-v2 bundle passing the independent verifier', async () => {
  const verdicts = JSON.parse(read('./verdicts.json'));
  for (const code of [
    'PASS', 'OMISSION', 'OMISSION_AT_CLOSE', 'INJECTION', 'REORDERING',
    'DUPLICATE_EXECUTION', 'ROLLBACK', 'EQUIVOCATION', 'PREV_CLOSE_MISSING',
    'SILENCE', 'BUILD_UNKNOWN', 'BEACON_MISMATCH', 'DEVICE_NOT_ENROLLED',
    'STALE_OPEN', 'EARLY_CLOSE', 'LATE_CLOSE', 'UNSUPPORTED_SUITE',
    'SUITE_DOWNGRADE', 'INVALID',
  ]) {
    assert.ok(verdicts[code] && verdicts[code].proves && verdicts[code].doesNotProve, `verdicts.json missing ${code}`);
  }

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

  const omitMap = structuredClone(filesMap);
  omitMap['executed_block.json'].executed_tx_ids = omitMap['executed_block.json'].executed_tx_ids.filter(
    (id) => id !== r2.stmt.body.tx_id,
  );
  const omitRes = await verifyBundle(omitMap, { expectDeviceId: info.deviceId });
  assert.equal(omitRes.ok, false);
  assert.ok(omitRes.lines.some((l) => l.includes('omission:')));

  assert.ok(r1.token.startsWith('GO1.'));
  const tokRes = await verifyStandaloneReceipt(r1.token, filesMap, { pinnedFingerprint: info.fingerprint });
  assert.equal(tokRes.ok, true, tokRes.lines.join('\n'));
  assert.ok(r3.token.length > 500);
});

/* ------------------------------------------------------------------ */
/* T1: no inline styles, CSP unchanged, local-only assets              */
/* ------------------------------------------------------------------ */

test('T1: index.html has no inline style attribute and keeps style-src self', () => {
  assert.equal(/\sstyle\s*=/i.test(INDEX), false, 'inline style attribute found in index.html');
  assert.equal(/javascript:/i.test(INDEX), false, 'javascript: URL found in index.html');
  assert.ok(INDEX.includes("style-src 'self'"), 'CSP must keep style-src self');
  assert.equal(INDEX.includes('unsafe-inline'), false, 'CSP must not be relaxed with unsafe-inline');
  assert.ok(CSS.includes("--go-bg: #f6f3eb;"), 'missing --go-bg token');
  assert.ok(CSS.includes("--go-primary: #2454ff;"), 'missing --go-primary token');
  assert.ok(CSS.includes("--go-border: #d6d0c5;"), 'missing --go-border token');
  assert.ok(CSS.includes("--go-mono: ui-monospace, SFMono-Regular, Consolas, monospace;"), 'missing --go-mono token');
});

test('T1b: app is fully local and offline capable (no remote assets or fonts)', () => {
  for (const [name, src] of [['index.html', INDEX], ['styles.css', CSS], ['app.js', APP]]) {
    assert.equal(/https?:\/\//.test(src), false, `${name} references a remote URL`);
  }
  assert.equal(/@import/.test(CSS), false, 'styles.css must not @import remote CSS');
  assert.equal(/url\(\s*['"]?https?:/.test(CSS), false, 'styles.css must not load remote url()');
  assert.equal(/fonts\.googleapis/.test(INDEX + CSS), false, 'no remote font host');
});

test('T1c: responsive breakpoints 320/375/768/1024 exist and motion is respected', () => {
  for (const px of ['1023px', '767px', '374px', '320px']) {
    assert.ok(CSS.includes(`@media (max-width: ${px})`), `missing breakpoint ${px}`);
  }
  assert.ok(CSS.includes('@media (prefers-reduced-motion: reduce)'), 'missing prefers-reduced-motion');
  assert.ok(CSS.includes('body.reduced-motion'), 'missing manual reduced-motion class');
});

/* ------------------------------------------------------------------ */
/* T2: safe DOM, no HTML string writes                                 */
/* ------------------------------------------------------------------ */

test('T2: app.js never writes HTML strings; safe helpers are used', () => {
  assert.equal(/\.innerHTML\s*=/.test(APP), false, 'innerHTML assignment found in app.js');
  assert.equal(/insertAdjacentHTML|outerHTML\s*=|document\.write/.test(APP), false, 'unsafe HTML API found');
  assert.ok(APP.includes('function makeEl('), 'missing safe element helper');
  assert.ok(APP.includes('textContent'), 'textContent must be used for device/user data');
  assert.ok(APP.includes('createTextNode'), 'renderTicketRow must build text nodes');
});

test('T2b: renderTicketRow renders XSS payloads as text, never elements', () => {
  const src = region(APP, 'ticket-row');
  const makeEl = (tag) => ({
    tagName: tag.toUpperCase(),
    children: [],
    style: {},
    className: '',
    _text: '',
    set innerHTML(_v) { throw new Error('innerHTML must not be used in renderTicketRow'); },
    set textContent(v) { this._text = String(v); },
    get textContent() { return this._text + this.children.map((c) => c.textContent).join(''); },
    appendChild(c) { this.children.push(c); },
  });
  const ctx = {
    document: {
      createElement: makeEl,
      createTextNode: (t) => ({ tagName: '#text', children: [], textContent: String(t) }),
    },
  };
  vm.runInNewContext(src, ctx);

  const row = ctx.renderTicketRow(1, '"><script>alert(1)</script>', '<img src=x onerror=alert(1)>', 'abcd1234', 1);
  const tags = [];
  const walk = (n) => {
    tags.push(n.tagName);
    for (const c of n.children || []) walk(c);
  };
  walk(row);
  assert.ok(!tags.includes('IMG'), 'XSS <img> element must not be created');
  assert.ok(!tags.includes('SCRIPT'), 'XSS <script> element must not be created');
  assert.ok(row.textContent.includes('<img src=x onerror=alert(1)>'));
  assert.ok(row.textContent.includes('"><script>alert(1)</script>'));
});

test('T2c: ledger rows render untrusted text safely', () => {
  const start = APP.indexOf('function renderLedgerRow');
  const end = APP.indexOf('\nasync function initGuidedRun', start);
  assert.ok(start > 0 && end > start, 'renderLedgerRow region not found');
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
  vm.runInNewContext(APP.slice(start, end), ctx);
  const row = ctx.renderLedgerRow('C-F', 'HOST/EMU-TESTED', '<script>evil</script>');
  assert.ok(row.textContent.includes('<script>evil</script>'));
  assert.equal(row.children.some((c) => c.tagName === 'SCRIPT'), false);
});

/* ------------------------------------------------------------------ */
/* T3: apiFetch structured errors + auth header semantics               */
/* ------------------------------------------------------------------ */

function fakeResponse({ ok, status, ctype, body }) {
  return {
    ok,
    status,
    headers: { get: (name) => (String(name).toLowerCase() === 'content-type' ? ctype : null) },
    text: async () => body,
  };
}

function loadApiFetch(fetchImpl, token = 'tok_test') {
  return loadRegion('apiFetch', {
    Headers,
    AbortController,
    setTimeout,
    clearTimeout,
    fetch: fetchImpl,
    bridgeToken: token,
  });
}

test('T3: apiFetch preserves non-JSON error text and checks HTTP status', async () => {
  const ctx = loadApiFetch(async () => fakeResponse({
    ok: false, status: 500, ctype: 'text/plain', body: 'boom: device write failed',
  }));
  const res = await ctx.apiFetch('/api/epoch/close', { method: 'POST', body: '{}' });
  assert.equal(res.ok, false);
  assert.equal(res.kind, 'http');
  assert.equal(res.status, 500);
  assert.ok(res.error.includes('boom: device write failed'), `error was: ${res.error}`);
  assert.equal(res.data, null);
});

test('T3b: apiFetch parses JSON error bodies and empty error bodies', async () => {
  const jsonCtx = loadApiFetch(async () => fakeResponse({
    ok: false, status: 403, ctype: 'application/json; charset=utf-8',
    body: '{"error":"read-only judge mode enabled; device mutations disabled"}',
  }));
  const jsonRes = await jsonCtx.apiFetch('/api/epoch/open', { method: 'POST', body: '{}' });
  assert.equal(jsonRes.kind, 'http');
  assert.ok(jsonRes.error.includes('read-only judge mode enabled'));

  const emptyCtx = loadApiFetch(async () => fakeResponse({
    ok: false, status: 502, ctype: 'application/json', body: '   ',
  }));
  const emptyRes = await emptyCtx.apiFetch('/api/status');
  assert.equal(emptyRes.kind, 'http');
  assert.equal(emptyRes.error, 'HTTP 502 with an empty body');
});

test('T3c: apiFetch returns timeout and parse failures as structured errors', async () => {
  const abortCtx = loadApiFetch(async () => {
    const err = new Error('aborted');
    err.name = 'AbortError';
    throw err;
  });
  const timeoutRes = await abortCtx.apiFetch('/api/status', { timeoutMs: 1234 });
  assert.equal(timeoutRes.ok, false);
  assert.equal(timeoutRes.kind, 'timeout');
  assert.ok(timeoutRes.error.includes('1234ms'), timeoutRes.error);

  const parseCtx = loadApiFetch(async () => fakeResponse({
    ok: true, status: 200, ctype: 'text/html', body: '<html>not json</html>',
  }));
  const parseRes = await parseCtx.apiFetch('/api/status');
  assert.equal(parseRes.ok, false);
  assert.equal(parseRes.kind, 'parse');
  assert.ok(parseRes.error.includes('not valid JSON'));
});

test('T3d: apiFetch uses the Authorization header, never a query token', async () => {
  const calls = [];
  const ctx = loadApiFetch(async (path, options) => {
    calls.push({ path, headers: options.headers });
    return fakeResponse({ ok: true, status: 200, ctype: 'application/json', body: '{"ok":true}' });
  });
  const res = await ctx.apiFetch('/api/status');
  assert.equal(res.ok, true);
  assert.equal(res.data.ok, true);
  assert.equal(calls.length, 1);
  assert.equal(calls[0].path, '/api/status');
  assert.equal(calls[0].path.includes('token'), false);
  assert.equal(calls[0].headers.get('Authorization'), 'Bearer tok_test');
  assert.equal(calls[0].headers.get('X-Glass-Token'), null, 'token must not be duplicated in a second header');
  assert.equal(/\?token=|token=\$\{/.test(APP), false, 'token must never be placed in a query string');
});

/* ------------------------------------------------------------------ */
/* T4: close flow shows SEALING, never timed dice frames               */
/* ------------------------------------------------------------------ */

test('T4: doCloseEpoch shows SEALING and contains no timed fake frames', () => {
  const start = APP.indexOf('async function doCloseEpoch');
  const end = APP.indexOf('\nfunction setCloseStage', start);
  assert.ok(start > 0 && end > start, 'doCloseEpoch not found');
  const body = APP.slice(start, end);
  assert.ok(body.includes('SEALING — WAITING FOR DEVICE'), 'missing SEALING stage text');
  assert.equal(/setTimeout|setInterval/.test(body), false, 'doCloseEpoch must not wait on timers');
  assert.equal(/rolling|rollFrames|dice/i.test(body), false, 'doCloseEpoch must not animate dice');
  assert.ok(body.includes('/api/epoch/close'), 'close must call the real bridge route');
  assert.ok(body.includes('OUTCOME UNKNOWN'), 'timeout must report an unknown outcome');
  assert.ok(INDEX.includes('Confirm Close Epoch'), 'close must require explicit confirmation');
});

/* ------------------------------------------------------------------ */
/* T5: navigation — 8 operational screens, ARIA tabs and panels        */
/* ------------------------------------------------------------------ */

const EXPECTED_SCREENS = ['overview', 'epoch', 'submit', 'receipts', 'verify', 'diagnostics', 'demo', 'settings'];

test('T5: nav exposes exactly the 8 operational screens with ARIA tabs', () => {
  const tabs = [...INDEX.matchAll(/<button class="navtab" role="tab" id="tab-([a-z]+)" data-screen="([a-z]+)" aria-controls="panel-([a-z]+)" aria-selected="(true|false)" tabindex="(-?\d)"/g)];
  assert.equal(tabs.length, 8, `expected 8 tabs, found ${tabs.length}`);
  assert.deepEqual(tabs.map((m) => m[2]), EXPECTED_SCREENS);
  for (const m of tabs) assert.equal(m[1], m[2]);
  for (const m of tabs) assert.equal(m[3], m[1]);
  assert.equal(tabs.filter((m) => m[4] === 'true').length, 1, 'exactly one tab must be selected');
  assert.equal(tabs.find((m) => m[4] === 'true')[2], 'overview', 'Overview must be the default screen');

  const panels = [...INDEX.matchAll(/<section id="panel-([a-z]+)" class="screen" role="tabpanel" aria-labelledby="tab-([a-z]+)"/g)];
  assert.equal(panels.length, 8, `expected 8 tabpanels, found ${panels.length}`);
  assert.deepEqual(panels.map((m) => m[1]), EXPECTED_SCREENS);
  for (const m of panels) assert.equal(m[1], m[2]);

  assert.ok(APP.includes("'ArrowDown'") && APP.includes("'ArrowRight'") && APP.includes("'ArrowUp'"));
  assert.ok(APP.includes("ev.key === 'Home'") && APP.includes("ev.key === 'End'"));
  assert.ok(APP.includes('btn.tabIndex = active ? 0 : -1'), 'roving tabindex missing');
  assert.ok(APP.includes('btn.focus()'), 'focus management missing');
});

test('T5b: mode badge defaults to DISCONNECTED, never REAL BOARD', () => {
  const m = INDEX.match(/<span id="mode-badge"[^>]*>([^<]+)<\/span>/);
  assert.ok(m, 'mode badge not found');
  assert.ok(['DISCONNECTED', 'SIMULATION'].includes(m[1].trim()), `default badge was ${m[1]}`);
  assert.equal(m[1].trim(), 'DISCONNECTED');
  assert.ok(APP.includes("setMode('LOCAL EMULATOR')"), 'bridge must start as LOCAL EMULATOR until status succeeds');
  assert.ok(APP.includes("label.includes('REAL') ? 'REAL BOARD'"), 'REAL BOARD promotion must require the bridge mode + status');
  assert.ok(APP.includes('Never claim REAL BOARD before a signed status handshake succeeds'));
  assert.ok(INDEX.includes('SIMULATION — NO BOARD OPERATION'), 'Demo Lab banner missing');
});

/* ------------------------------------------------------------------ */
/* T6: verification states — locator-only is never VERIFIED            */
/* ------------------------------------------------------------------ */

test('T6: locator-only input cannot render VERIFIED', () => {
  const ctx = loadRegion('verify-summary');
  const locator = ctx.deriveVerificationSummary({ kind: 'locator', vr: null, complete: false });
  assert.notEqual(locator.overall, 'VERIFIED');
  assert.ok(locator.overall.startsWith('LOCATOR'), locator.overall);
  const receiptRow = locator.rows.find((r) => r.key === 'receipt');
  assert.equal(receiptRow.result, 'NO');
  const sigRow = locator.rows.find((r) => r.key === 'signature');
  assert.equal(sigRow.result, 'NOT CHECKED');

  const failedToken = ctx.deriveVerificationSummary({
    kind: 'token',
    vr: { ok: false, lines: ['RECEIPT_AUTHENTIC: NO (bad signature)'] },
    complete: false,
  });
  assert.equal(failedToken.overall, 'INVALID');

  const verifiedToken = ctx.deriveVerificationSummary({
    kind: 'token',
    vr: { ok: true, lines: ['RECEIPT_AUTHENTIC: YES (epoch 1)', 'PIN_STATUS: PINNED (matches saved fingerprint)'] },
    complete: false,
  });
  assert.equal(verifiedToken.overall, 'VERIFIED');

  const unpinnedToken = ctx.deriveVerificationSummary({
    kind: 'token',
    vr: { ok: true, lines: ['RECEIPT_AUTHENTIC: YES (epoch 1)', 'PIN_STATUS: NOT PINNED'] },
    complete: false,
  });
  assert.equal(unpinnedToken.overall, 'PARTIALLY VERIFIED');

  // A key loaded from the same untrusted bundle is not a pin.
  const bundleKeyOnly = ctx.deriveVerificationSummary({
    kind: 'token',
    vr: {
      ok: true,
      lines: ['RECEIPT_AUTHENTIC: YES (epoch 1)', 'PIN_STATUS: PINNED (matches loaded device_public_key.json)'],
    },
    complete: false,
  });
  assert.equal(bundleKeyOnly.rows.find((r) => r.key === 'identity').result, 'BUNDLE KEY ONLY');
  assert.equal(bundleKeyOnly.overall, 'PARTIALLY VERIFIED');
  assert.notEqual(bundleKeyOnly.overall, 'VERIFIED');
});

test('T6b: bundle verification distinguishes incomplete evidence from failure', () => {
  const ctx = loadRegion('verify-summary');
  const partial = ctx.deriveVerificationSummary({
    kind: 'bundle',
    vr: { ok: true, lines: ['RECEIPT_AUTHENTIC: YES', 'INCLUDED_IN_FINAL_CLOSE: YES', 'PRESENT_IN_EXECUTION: YES'] },
    complete: false,
  });
  assert.equal(partial.overall, 'PARTIALLY VERIFIED');
  assert.equal(partial.rows.find((r) => r.key === 'complete').result, 'INCOMPLETE');

  const omitted = ctx.deriveVerificationSummary({
    kind: 'bundle',
    vr: { ok: false, lines: ['RECEIPT_AUTHENTIC: YES', 'omission: tx dropped'] },
    complete: true,
  });
  assert.equal(omitted.overall, 'INVALID');
  assert.equal(omitted.rows.find((r) => r.key === 'exec').result, 'OMISSION');
});

/* ------------------------------------------------------------------ */
/* T7: capability map is never hardcoded BOARD VERIFIED                */
/* ------------------------------------------------------------------ */

test('T7: capability labels come from the ledger and current build', () => {
  const ctx = loadRegion('capability');
  assert.equal(ctx.capabilityLabel('BOARD-TESTED', false), 'PREVIOUS BUILD TEST');
  assert.equal(ctx.capabilityLabel('BOARD-TESTED', true), 'VERIFIED ON CURRENT BUILD');
  assert.equal(ctx.capabilityLabel('NOT USED', false), 'NOT VERIFIED ON CURRENT BUILD');
  assert.equal(ctx.capabilityLabel('USED (BOARD-TESTED v0.2)', false), 'PREVIOUS BUILD TEST');
  assert.equal(APP.includes('BOARD VERIFIED'), false, 'hardcoded BOARD VERIFIED string still present');
  assert.ok(APP.includes("fetch('../evidence/ledger.json'"), 'capability map must read the evidence ledger');
  assert.ok(APP.includes('currentBuildMatch'), 'capability map must key on a current-build test report');
});

/* ------------------------------------------------------------------ */
/* T8: manual out-of-band pinning rejects mismatch                     */
/* ------------------------------------------------------------------ */

test('T8: fingerprint pinning compares manual input and rejects mismatch', () => {
  const ctx = loadRegion('pin');
  assert.equal(ctx.fingerprintMatches('alpha beta gamma', 'alpha beta gamma'), true);
  assert.equal(ctx.fingerprintMatches('alpha beta gamma', 'alpha beta delta'), false);
  assert.equal(ctx.fingerprintMatches('abcdef0123456789', 'abcdef0123456789ffff'), true);

  const missing = ctx.evaluatePin('', 'alpha beta', 'oled');
  assert.equal(missing.ok, false);
  assert.equal(missing.reason, 'MISSING');

  const noDevice = ctx.evaluatePin('alpha beta', '', 'oled');
  assert.equal(noDevice.ok, false);
  assert.equal(noDevice.reason, 'NO_DEVICE');

  const mismatch = ctx.evaluatePin('alpha beta', 'gamma delta', 'oled');
  assert.equal(mismatch.ok, false);
  assert.equal(mismatch.reason, 'MISMATCH');
  assert.ok(mismatch.message.includes('PIN REJECTED'));

  const tofu = ctx.evaluatePin('alpha beta', 'alpha beta', 'none');
  assert.equal(tofu.ok, true);
  assert.equal(tofu.method, 'TOFU');

  const manual = ctx.evaluatePin('alpha beta', 'alpha beta', 'oled');
  assert.equal(manual.method, 'MANUAL');
  assert.ok(INDEX.includes('DEVELOPMENT / TOFU'), 'TOFU label missing from settings');
  assert.ok(APP.includes("localStorage.setItem('glass_pinned_fp'"), 'pin must be stored locally');
});

/* ------------------------------------------------------------------ */
/* T9: operational empty/loading/error states and read-only control    */
/* ------------------------------------------------------------------ */

test('T9: every operational page has empty/loading/error state hooks', () => {
  for (const id of [
    'ov-activity-empty', 'epoch-state-msg', 'si-stage-error', 'rc-empty',
    've-state', 'capability-state', 'dg-events-empty', 'set-pin-error',
  ]) {
    assert.ok(INDEX.includes(`id="${id}"`), `missing state hook ${id}`);
  }
  assert.ok(INDEX.includes('data-state="empty"') || INDEX.includes('data-state="loading"'));
  assert.ok(APP.includes("dataset.state = 'error'") || APP.includes("dataset.state = 'loading'"));
});

test('T9b: READ-ONLY state is visible and disables mutations', () => {
  assert.ok(INDEX.includes('id="readonly-badge"'), 'missing READ-ONLY badge');
  assert.ok(APP.includes("document.body.classList.toggle('is-readonly'"), 'missing read-only body state');
  assert.ok(APP.includes('state.locked'), 'missing mutation lock flag');
  assert.ok(APP.includes('readOnly'), 'missing bridge read-only flag handling');
  const mutability = APP.slice(APP.indexOf('function updateMutability'), APP.indexOf('function setSubmitStage'));
  for (const id of ['btn-open-epoch', 'btn-close-epoch', 'btn-submit-intent', 'btn-diag-probe', 'btn-slash-bond']) {
    assert.ok(mutability.includes(id), `${id} not gated by mutability`);
  }
  assert.ok(mutability.includes('locked'));
});

test('T9c: submit stages and ambiguous outcome wording exist', () => {
  for (const stage of [
    'READY', 'VALIDATING LOCALLY', 'ENCRYPTING CELL', 'SENDING TO BOARD',
    'WAITING FOR BOARD', 'ACCEPTED — RECEIPT AVAILABLE',
  ]) {
    assert.ok(INDEX.includes(stage), `missing submit stage ${stage}`);
  }
  assert.ok(INDEX.includes('OUTCOME UNKNOWN — LOOK UP RECEIPT BEFORE RETRYING'));
  assert.equal(/autoRetry|retryCount|retry\(/i.test(APP), false, 'ambiguous mutations must not auto-retry');
});

/* ------------------------------------------------------------------ */
/* T10: diagnostics placement + honest unknown telemetry               */
/* ------------------------------------------------------------------ */

test('T10: isolation probe lives in Diagnostics and OLED/BIO never fake a green state', () => {
  const diagPanel = INDEX.slice(INDEX.indexOf('id="panel-diagnostics"'), INDEX.indexOf('id="panel-demo"'));
  assert.ok(diagPanel.includes('id="btn-diag-probe"'), 'probe must live in Diagnostics');
  assert.ok(diagPanel.includes('SACRIFICIAL PROCESS'), 'probe warning missing');
  assert.ok(diagPanel.includes('never a side effect of submitting an intent'));
  const submitPanel = INDEX.slice(INDEX.indexOf('id="panel-submit"'), INDEX.indexOf('id="panel-receipts"'));
  assert.equal(submitPanel.includes('live-trap'), false, 'probe must not sit next to Submit');

  assert.ok(APP.includes("state.status ? 'NO TELEMETRY' : 'UNAVAILABLE'"), 'OLED/BIO must be labelled unknown');
  assert.ok(INDEX.includes('SELF-REPORTED'), 'build must be labelled SELF-REPORTED');
  assert.ok(APP.includes('UNMEASURED (all-zero boot_report_hash'), 'boot posture must be labelled unmeasured');
  assert.ok(APP.includes('st.rollback_detected'), 'rollback detection flag must be surfaced');
  assert.ok(INDEX.includes('id="dg-rollback"'), 'diagnostics needs a rollback row');
  assert.ok(INDEX.includes('id="ep-beacon"'), 'epoch screen needs the beacon commitment');
  assert.ok(INDEX.includes('id="ov-warning"'), 'overview needs a warning slot');
});

test('T10b: Demo Lab keeps the simulation banner and simulation-only mode', () => {
  const demoPanel = INDEX.slice(INDEX.indexOf('id="panel-demo"'), INDEX.indexOf('id="panel-settings"'));
  assert.ok(demoPanel.includes('SIMULATION — NO BOARD OPERATION'));
  assert.ok(APP.includes("setMode('SIMULATION')"), 'demo actions must switch the badge to SIMULATION');
  assert.ok(APP.includes("mode: 'SIMULATION'"), 'simulated status must be labelled SIMULATION');
  assert.ok(APP.includes('Demo Lab'), 'demo lab reference missing');
});

test('T11: receipts expose locator-only and final position semantics', () => {
  assert.ok(INDEX.includes('LOCATOR ONLY — FULL RECEIPT NOT LOADED'));
  assert.ok(APP.includes("'LOCATOR ONLY'"), 'receipt rows must mark locator-only');
  assert.ok(INDEX.includes('Final position'), 'receipts table needs a final position column');
  assert.ok(INDEX.includes('device ms'), 'accepted time must be labelled device time, not wall clock');
  assert.ok(APP.includes('/api/receipt/lookup?epoch='), 'locator lookup route missing');
});
