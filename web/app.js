import { verifyBundle, verifyStandaloneReceipt } from '../verifier/js/glass_verify.mjs';
import { SimOrderer } from './sim_orderer.mjs';

const qs = new URLSearchParams(window.location.search);
const hs = new URLSearchParams(window.location.hash.replace(/^#/, ''));
let bridgeToken = hs.get('token') || '';
if (bridgeToken) {
  sessionStorage.setItem('glass_bridge_token', bridgeToken);
  const cleanHash = window.location.hash.replace(/([#&])token=[^&]*/g, '$1').replace(/^[#&]+|[#&]+$/g, '');
  history.replaceState(null, '', window.location.pathname + window.location.search + (cleanHash ? `#${cleanHash}` : ''));
} else {
  bridgeToken = sessionStorage.getItem('glass_bridge_token') || '';
}
const judgeAutoplay = qs.get('judge') === '1';

let verdicts = {};
let lastCaughtCode = null;
let sim = new SimOrderer();
let mode = 'SIMULATED'; // SIMULATED | LOCAL EMULATOR | REAL BOARD
let bridgeConnected = false;
let bridgeModeLabel = 'LOCAL EMULATOR';
let readOnly = false;
let lastBoardEpoch = 0;
let pinnedFp = '';
let bridgeFp = '';
let bridgeDevId = '';
let currentOpen = null;
let currentBundle = null;
let latestToken = '';
let nextNonce = 1;
let shameCount = 0;
let soundEnabled = false;
let audioCtx = null;
let judgeTimer = null;

const $ = (id) => document.getElementById(id);

function setModeBadge(newMode) {
  mode = newMode;
  const el = $('mode-badge');
  el.textContent = newMode;
  el.className = 'mode-badge ' + (
    newMode.startsWith('REAL') ? 'mode-REAL' :
    newMode.startsWith('LOCAL') ? 'mode-LOCAL' : 'mode-SIMULATED'
  );
}

function playStampSound() {
  if (!soundEnabled) return;
  try {
    audioCtx = audioCtx || new (window.AudioContext || window.webkitAudioContext)();
    const osc = audioCtx.createOscillator();
    const gain = audioCtx.createGain();
    osc.type = 'triangle';
    osc.frequency.setValueAtTime(190, audioCtx.currentTime);
    osc.frequency.exponentialRampToValueAtTime(65, audioCtx.currentTime + 0.09);
    gain.gain.setValueAtTime(0.12, audioCtx.currentTime);
    gain.gain.exponentialRampToValueAtTime(0.001, audioCtx.currentTime + 0.1);
    osc.connect(gain);
    gain.connect(audioCtx.destination);
    osc.start();
    osc.stop(audioCtx.currentTime + 0.11);
  } catch {}
}

function switchScreen(name) {
  document.querySelectorAll('.tab-btn').forEach((b) => {
    b.classList.toggle('active', b.dataset.screen === name);
  });
  document.querySelectorAll('.screen').forEach((s) => {
    s.classList.toggle('active', s.id === `screen-${name}`);
  });
}

async function apiFetch(path, opts = {}) {
  const headers = new Headers(opts.headers || {});
  if (bridgeToken) headers.set('Authorization', `Bearer ${bridgeToken}`);
  if (opts.body && !headers.has('Content-Type')) headers.set('Content-Type', 'application/json');
  const res = await fetch(path, { ...opts, headers });
  const data = await res.json();
  if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
  return data;
}

function detectVerdictCode(res, overrideCode = null) {
  if (overrideCode) return overrideCode;
  if (res.ok) return 'PASS';
  const joined = (res.lines || []).join('\n');
  for (const k of [
    'PREV_CLOSE_MISSING', 'BUILD_UNKNOWN', 'SILENCE', 'DEVICE_NOT_ENROLLED', 'EQUIVOCATION', 'ROLLBACK',
    'DUPLICATE_EXECUTION', 'BEACON_MISMATCH', 'UNSUPPORTED_SUITE', 'SUITE_DOWNGRADE',
  ]) {
    if (res.verdict === k || joined.includes(k)) return k;
  }
  if (joined.includes('omission:')) return 'OMISSION';
  if (joined.includes('injection:')) return 'INJECTION';
  if (joined.includes('reordering:')) return 'REORDERING';
  if (joined.includes('min_window_ms')) return 'EARLY_CLOSE';
  if (joined.includes('max_window_ms')) return 'LATE_CLOSE';
  return 'INVALID';
}

function showGotcha(code, verifyRes, note = '') {
  const info = verdicts[code] || verdicts.INVALID || {
    title: code, headline: '', plain: '', proves: [], doesNotProve: [], badge: 'fail',
  };
  const card = $('gotcha-card');
  card.classList.remove('hidden', 'pass', 'fail');
  card.classList.add(info.badge === 'pass' ? 'pass' : 'fail');
  $('gotcha-code').textContent = `${code} (${mode})`;
  $('gotcha-title').textContent = info.title;
  $('gotcha-headline').textContent = info.headline;
  $('gotcha-plain').textContent = note ? `${info.plain} ${note}` : info.plain;

  const pUl = $('gotcha-proves');
  pUl.innerHTML = '';
  for (const p of info.proves || []) {
    const li = document.createElement('li');
    li.textContent = p;
    pUl.appendChild(li);
  }
  const lUl = $('gotcha-limits');
  lUl.innerHTML = '';
  for (const l of info.doesNotProve || []) {
    const li = document.createElement('li');
    li.textContent = l;
    lUl.appendChild(li);
  }
  $('gotcha-raw').textContent = (verifyRes?.lines || []).join('\n');

  if (code !== 'PASS') {
    shameCount += 1;
    $('shame-pill').textContent = String(shameCount);
  }
  updateSlashButton(code);
}

// GlassLog.sol exposes two slash paths (BEACON_FRAUD and REORDER); INJECTION/OMISSION are
// provable from receipts but have no on-chain slashing entry point in v1, so the button
// falls back to staking the sequencer bond and says so.
function updateSlashButton(code) {
  lastCaughtCode = code;
  const btn = $('btn-slash-bond');
  const status = $('slash-status');
  if (!btn) return;
  const relevant = code === 'OMISSION' || code === 'REORDERING';
  btn.disabled = !relevant || !currentBundle || (mode !== 'SIMULATED' && readOnly);
  if (!status) return;
  if (!relevant) {
    status.textContent = '';
  } else if (code === 'REORDERING') {
    status.textContent = 'ready: slashForReorder (needs anchored epoch + executeBatch on-chain)';
  } else {
    status.textContent = 'GlassLog.sol has no omission slash; this stakes a bond (stakeSequencerBond)';
  }
}

function updateControlsForState(stateName, epochNum, countNum, remainingBudget) {
  $('box-state').textContent = stateName;
  $('box-epoch').textContent = String(epochNum);
  $('box-count').textContent = String(countNum);
  if (remainingBudget !== undefined && remainingBudget !== null) {
    $('cap-pill').textContent = `${remainingBudget} / 82`;
  }
  const isOpen = stateName === 'Open';
  const hasBundle = Boolean(currentBundle);
  const canMutate = !(mode !== 'SIMULATED' && readOnly);

  $('btn-open').disabled = !canMutate || isOpen;
  $('btn-fill-sample').disabled = !canMutate || !isOpen;
  $('btn-send').disabled = !canMutate || !isOpen;
  $('btn-close').disabled = !canMutate || !isOpen || countNum === 0;

  $('atk-honest').disabled = !hasBundle;
  $('atk-omit').disabled = !hasBundle || countNum < 2;
  $('atk-inject').disabled = !hasBundle;
  $('atk-reorder').disabled = !hasBundle || countNum < 2;
  $('btn-download-bundle').disabled = !hasBundle;
}

function renderTicketRow(seq, user, msg, txId, finalPos = null) {
  const row = document.createElement('div');
  row.className = 'ticket';
  const left = document.createElement('div');
  const posTag = finalPos ? ` -> final #${finalPos}` : '';

  const seqSpan = document.createElement('span');
  seqSpan.className = 'seq';
  seqSpan.textContent = `ticket #${seq}${posTag}`;
  left.appendChild(seqSpan);
  left.appendChild(document.createTextNode(' \u00b7 '));

  const userStrong = document.createElement('strong');
  userStrong.textContent = String(user);
  left.appendChild(userStrong);
  left.appendChild(document.createTextNode(`: ${String(msg)} `));

  const txDiv = document.createElement('div');
  txDiv.style.fontFamily = 'var(--mono)';
  txDiv.style.fontSize = '0.72rem';
  txDiv.style.color = 'var(--muted)';
  txDiv.textContent = `tx ${String(txId).slice(0, 14)}...`;
  left.appendChild(txDiv);

  const stamp = document.createElement('span');
  stamp.className = 'wax-stamp';
  stamp.textContent = 'SEALED';
  row.appendChild(left);
  row.appendChild(stamp);
  return row;
}

async function doOpenEpoch() {
  if (mode === 'SIMULATED') {
    currentOpen = await sim.openEpoch();
    currentBundle = null;
    $('ticket-queue').innerHTML = '';
    $('dice-box').textContent = `Dice commitment locked: ${currentOpen.body.beacon_commitment.slice(0, 20)}...`;
    updateControlsForState('Open', currentOpen.body.epoch, 0, sim.capacityBudget);
  } else {
    const res = await apiFetch('/api/epoch/open', { method: 'POST', body: '{}' });
    currentOpen = res.open;
    currentBundle = null;
    $('ticket-queue').innerHTML = '';
    $('dice-box').textContent = `Dice commitment locked: ${String(currentOpen.body.beacon_commitment).slice(0, 20)}...`;
    await refreshBridgeStatus();
  }
}

async function doSendNote(user, message) {
  const nonce = nextNonce++;
  if (mode === 'SIMULATED') {
    const out = await sim.submitNote(user, message, nonce);
    latestToken = out.token;
    $('piy-token').value = latestToken;
    $('ticket-queue').appendChild(renderTicketRow(out.stmt.body.sequence, user, message, out.stmt.body.tx_id));
    $('latest-ticket-link').href = `../verifier/js/receipt.html#GO1.${latestToken.replace(/^GO1\./, '')}`;
    $('latest-ticket-link').classList.remove('hidden');
    renderReceiptQr(latestToken);
    playStampSound();
    updateControlsForState('Open', sim.epoch, sim.accepted.length, sim.capacityBudget);
  } else {
    const res = await apiFetch('/api/intent/send', {
      method: 'POST',
      body: JSON.stringify({ user, message, nonce }),
    });
    if ($('chk-blackhole-usb')?.checked) {
      $('qr-card')?.classList.add('hidden');
      $('latest-ticket-link')?.classList.add('hidden');
      await refreshBridgeStatus();
      $('hw-strip-detail').textContent =
        `Host BLACKHOLED USB receipt for seq #${res.receipt.body.sequence} — scan the 58x58 GO1C QR straight off the physical SH1106 OLED!`;
      return;
    }
    latestToken = res.token;
    $('piy-token').value = latestToken;
    $('ticket-queue').appendChild(
      renderTicketRow(res.receipt.body.sequence, user, message, res.receipt.body.tx_id)
    );
    $('latest-ticket-link').href = `../verifier/js/receipt.html#GO1.${latestToken.replace(/^GO1\./, '')}`;
    $('latest-ticket-link').classList.remove('hidden');
    renderReceiptQr(latestToken);
    playStampSound();
    await refreshBridgeStatus();
  }
}

async function doCloseEpoch() {
  const dice = $('dice-box');
  dice.classList.add('rolling');
  const rollFrames = ['[ . ] rolling dice...', '[ : ] spilling sealed beacon...', '[ :: ] sorting SHA256(GO-ORD-v2)...'];
  for (const frame of rollFrames) {
    dice.textContent = frame;
    if (!document.body.classList.contains('reduced-motion')) {
      await new Promise((r) => setTimeout(r, 170));
    }
  }
  dice.classList.remove('rolling');

  if (mode === 'SIMULATED') {
    const { close, bundle } = await sim.closeEpoch();
    currentBundle = bundle;
    dice.textContent = `Revealed dice: ${String(close.body.beacon).slice(0, 20)}... | ordered_list_hash: ${String(close.body.ordered_list_hash).slice(0, 14)}...`;
    $('ticket-queue').innerHTML = '';
    for (const row of bundle._metaAccepted) {
      $('ticket-queue').appendChild(renderTicketRow(row.sequence, row.user, row.message, row.tx_id, row.final_position));
    }
    updateControlsForState('Closed', close.body.epoch, bundle.accepted.length, sim.capacityBudget);
  } else {
    const { close } = await apiFetch('/api/epoch/close', { method: 'POST', body: '{}' });
    const exp = await apiFetch(`/api/epoch/export?epoch=${close.body.epoch}`);
    currentBundle = {
      device_public_key: exp.device_public_key,
      epoch_open: exp.epoch_open,
      accepted: exp.accepted,
      receipts: exp.receipts,
      close: exp.close,
    };
    dice.textContent = `Revealed dice: ${String(close.body.beacon).slice(0, 20)}... | ordered_list_hash: ${String(close.body.ordered_list_hash).slice(0, 14)}...`;
    $('ticket-queue').innerHTML = '';
    for (const row of exp.accepted) {
      $('ticket-queue').appendChild(renderTicketRow(row.sequence, 'user', '(encrypted plaintext sealed)', row.tx_id, row.final_position));
    }
    await refreshBridgeStatus();
  }
  await runMalloryAction('honest');
}

function makeFilesMapFromBundle(bundle, executedTxIds) {
  const map = {
    'device_public_key.json': structuredClone(bundle.device_public_key),
    'epoch_open.json': structuredClone(bundle.epoch_open),
    'accepted.json': structuredClone(bundle.accepted),
    'close.json': structuredClone(bundle.close),
    'executed_block.json': { executed_tx_ids: executedTxIds },
    receipts: bundle.receipts || [],
  };
  return map;
}

async function runMalloryAction(kind) {
  if (kind === 'rewind') {
    const res = await fetchBundleFromRepo('evidence/rollback');
    const vr = await verifyBundle(res, { witnessCounter: 99 });
    showGotcha('ROLLBACK', vr, 'Checked real signed SafeReadOnly rollback fixture + ahead witness counter.');
    return;
  }
  if (kind === 'withhold') {
    const res = await fetchBundleFromRepo('evidence/prev_close_missing');
    const vr = await verifyBundle(res);
    showGotcha('PREV_CLOSE_MISSING', vr, 'Epoch 2 opened over Epoch 1 while Close 1 was absent (unattributable without independent custody).');
    return;
  }
  if (!currentBundle) return;
  const ordered = currentBundle.accepted.map((a) => a.tx_id);

  if (kind === 'wrong_device') {
    const fMap = makeFilesMapFromBundle(currentBundle, ordered);
    const vr = await verifyBundle(fMap, { expectDeviceId: 'ff'.repeat(32) });
    showGotcha('DEVICE_NOT_ENROLLED', vr, 'User pinned an expected device_id that did not match this box.');
    return;
  }

  let execIds = [...ordered];
  let forcedCode = null;
  if (kind === 'omit') {
    const target = currentBundle.accepted.find((r) => r.sequence === 2) || currentBundle.accepted[0];
    execIds = ordered.filter((id) => id !== target.tx_id);
    forcedCode = 'OMISSION';
  } else if (kind === 'inject') {
    execIds.push('ee'.repeat(32));
    forcedCode = 'INJECTION';
  } else if (kind === 'reorder') {
    if (execIds.length >= 2) {
      [execIds[0], execIds[1]] = [execIds[1], execIds[0]];
    }
    forcedCode = 'REORDERING';
  }
  const fMap = makeFilesMapFromBundle(currentBundle, execIds);
  const vr = await verifyBundle(fMap, { expectDeviceId: bridgeDevId || currentBundle.device_public_key.device_id });
  const code = detectVerdictCode(vr, vr.ok ? null : forcedCode);
  showGotcha(code, vr);
}

async function fetchBundleFromRepo(relDir) {
  const base = `../${relDir}`;
  const req = async (p) => {
    const r = await fetch(`${base}/${p}`);
    if (!r.ok) return null;
    return r.json();
  };
  const files = {
    'device_public_key.json': await req('device_public_key.json'),
    'epoch_open.json': await req('epoch_open.json'),
    'accepted.json': await req('accepted.json'),
    'close.json': await req('close.json'),
    'status.json': await req('status.json'),
    'executed_block.json': await req('executed_block.json'),
    receipts: [],
  };
  for (let i = 1; i <= 3; i++) {
    const rr = await req(`receipts/000${i}.json`);
    if (rr) files.receipts.push([`000${i}.json`, rr]);
  }
  return files;
}

async function renderReceiptQr(token) {
  const card = $('qr-card');
  const canvas = $('receipt-qr-canvas');
  const cap = $('qr-caption');
  if (!card || !canvas || !token) return;
  card.classList.remove('hidden');
  const cleanTok = `GO1.${token.replace(/^GO1\./, '')}`;
  const verifyUrl = `${window.location.origin}/verifier/js/receipt.html#${cleanTok}`;
  try {
    const qr = await apiFetch('/api/qr', {
      method: 'POST',
      body: JSON.stringify({ data: verifyUrl }),
    });
    const w = qr.width;
    const quiet = 4;
    const scale = Math.max(2, Math.floor(180 / (w + quiet * 2)));
    const px = (w + quiet * 2) * scale;
    canvas.width = px;
    canvas.height = px;
    const ctx = canvas.getContext('2d');
    ctx.fillStyle = '#ffffff';
    ctx.fillRect(0, 0, px, px);
    ctx.fillStyle = '#0f172a';
    for (let y = 0; y < w; y++) {
      const row = qr.rows[y] || '';
      for (let x = 0; x < w; x++) {
        if (row[x] === '1') {
          ctx.fillRect((x + quiet) * scale, (y + quiet) * scale, scale, scale);
        }
      }
    }
    if (cap) {
      cap.textContent = `Scan with phone or receipt.html camera (${w}x${w} QR) -> verifies Ed25519 + pinned device_id offline.`;
    }
  } catch {
    if (cap) {
      cap.textContent = 'QR image requires glassctl serve (/api/qr); use Open GO1 Ticket Card or Copy GO1 Token.';
    }
  }
}

function updateHwStrip(statusBody = null) {
  const titleEl = $('hw-strip-title');
  const detailEl = $('hw-strip-detail');
  const toggleBtn = $('mode-toggle-btn');
  const pingBtn = $('btn-ping-board');
  const trapBtn = $('btn-live-trap');
  const expBtn = $('btn-export-latest');
  if (!titleEl || !detailEl) return;

  if (mode === 'SIMULATED') {
    titleEl.textContent = 'Playable Toy Mode (Browser Simulation)';
    detailEl.textContent = bridgeConnected
      ? 'Running in browser simulation so you can test attacks freely without touching silicon RRAM. Click "Back to Live Board" anytime.'
      : 'Running in browser simulation. To drive the live Dabao silicon board, open the tokenized URL printed by glassctl --hid --state-dir ... serve.';
    if (toggleBtn) {
      toggleBtn.classList.toggle('hidden', !bridgeConnected);
      toggleBtn.textContent = 'Back to Live Board';
    }
    if (pingBtn) pingBtn.classList.add('hidden');
    if (trapBtn) trapBtn.classList.add('hidden');
    if (expBtn) expBtn.classList.add('hidden');
    return;
  }

  titleEl.textContent = `Live Hardware Notary (${mode})${readOnly ? ' — READ-ONLY' : ''}`;
  if (statusBody) {
    lastBoardEpoch = Number(statusBody.epoch || 0);
    detailEl.textContent =
      `State: ${statusBody.state} | Epoch: ${statusBody.epoch} | RRAM budget: ${statusBody.remaining_intent_capacity} / 82 intents left (OWC ${statusBody.counter_value} / 10,000)` +
      (readOnly ? ' · Write mutations locked (--read-only).' : ' · Live USB HID + OLED active.');
  } else {
    detailEl.textContent = 'Connected to live bridge. Click "Ping Live Board & OLED" to query ChallengeStatus.';
  }
  if (toggleBtn) {
    toggleBtn.classList.remove('hidden');
    toggleBtn.textContent = 'Try Playable Toy';
  }
  if (pingBtn) pingBtn.classList.remove('hidden');
  if (trapBtn) trapBtn.classList.remove('hidden');
  if (expBtn) expBtn.classList.toggle('hidden', lastBoardEpoch < 1);
}

async function refreshBridgeStatus() {
  const stRes = await apiFetch('/api/status');
  const sb = stRes.status.body;
  bridgeFp = stRes.fingerprint;
  bridgeDevId = sb.device_id;
  $('fp-pill').textContent = bridgeFp;
  updateControlsForState(sb.state, sb.epoch, sb.accepted_count, sb.remaining_intent_capacity);
  updateHwStrip(sb);
}

async function initChipMap() {
  const cards = [
    { name: 'MMU Process Isolation (hostlink vs ordererd)', status: 'BOARD', badge: 'BOARD VERIFIED', desc: 'Dabao PID 9->8 probes A1, A2 canary, D, C1-C4 all DENIED on secure (ALLOWED on control); Sv32 LoadPageFault terminated PID 9.' },
    { name: 'Beacon Ordering & Fixed Binary Protocol', status: 'EMULATED', badge: 'EMULATED + TESTED', desc: '100,000 pure-shuffle trials (chi2 uniform), leaky-beacon negative control, byte-flip mutation suite all pass.' },
    { name: 'Authenticated Journal & 5x Power-Cut Recovery', status: 'BOARD', badge: 'BOARD VERIFIED', desc: 'Recover() verified 26 Ed25519 records on Dabao across 5x physical USB power yanks (2456-2601ms, busy=3..4) w/ identical retry receipts.' },
    { name: 'One-Way Counter Rollback Detection', status: 'BOARD', badge: 'BOARD + HOST', desc: 'Hardware OWC slot 128 persisted Epoch 1 -> 2 across reflashes & 5x USB power yanks on Dabao GH52HY; snapshot fork -> SAFE_READ_ONLY tested on host.' },
    { name: 'RRAM Wear / Bounded Epoch Capacity', status: 'BOARD', badge: 'BOARD MEASURED', desc: '1,390 slots -> 64 intents in Epoch 1 + 18 in Epoch 2 = 82 max; board GH52HY ran 26 intents (remaining_cap=54, ~854 slots free).' },
    { name: 'BIO Front Panel & SH1106 OLED', status: 'BOARD', badge: 'BOARD VERIFIED', desc: 'Silicon witness-bench 64/64 (2ms), bio-cycles, bio-panel PB4/PB5, bio-fifo, & SH1106 PB11/PB12 0x3c 41/41 I2C ACK verified on Dabao.' },
    { name: 'On-Chain Noticeboard (GlassLog.sol)', status: 'EMULATED', badge: 'FOUNDRY TESTED', desc: 'Emits ClosePosted/CloseData/OrderedList; verifiers filter unauthenticated spam.' },
    { name: 'Physical Die / Silicon Integrity (IRIS)', status: 'NOT_RUN', badge: 'NOT COVERED', desc: 'Open RTL makes design inspectable; physical chip authenticity still requires microscope inspection.' },
  ];
  const grid = $('chip-grid');
  grid.innerHTML = '';
  for (const c of cards) {
    const el = document.createElement('div');
    el.className = 'chip-card';
    const cls = c.status === 'BOARD' ? 'status-BOARD' : c.status === 'EMULATED' ? 'status-EMULATED' : 'status-NOT_RUN';
    el.innerHTML = `<div class="ticket-row"><strong class="chip-title">${c.name}</strong><span class="status-chip ${cls}">${c.badge}</span></div>
      <div class="stat-label">${c.desc}</div>`;
    grid.appendChild(el);
  }
}

async function startJudgeWalkthrough() {
  $('judge-banner').classList.remove('hidden');
  const setCap = (txt) => { $('judge-caption').textContent = txt; };
  const pause = (ms) => new Promise((r) => { judgeTimer = setTimeout(r, document.body.classList.contains('reduced-motion') ? 150 : ms); });
  if (mode !== 'SIMULATED' && readOnly) {
    switchScreen('guided');
    setCap(`Connected to ${mode} (read-only): showing live board status, posture & Guided Run ledger.`);
    return;
  }
  switchScreen('playground');
  try {
    if (!sim.descriptor) {
      await sim.init();
    }
    setCap('Step 1/4: Opening a fresh round and locking a secret dice commitment...');
    await doOpenEpoch();
    await pause(900);
    setCap('Step 2/4: Alice, Bob, and Carol drop sealed notes and receive signed GO1 tickets...');
    await doSendNote('alice', 'pay shopkeeper $5');
    await doSendNote('bob', 'mint pass #42');
    await doSendNote('carol', 'vote yes on #7');
    await pause(1100);
    setCap('Step 3/4: Closing round, revealing dice, and running honest ledger verification...');
    await doCloseEpoch();
    await pause(1300);
    setCap('Step 4/4: Mallory tries to skip Bob — verifier catches OMISSION immediately!');
    await runMalloryAction('omit');
    setCap('Walkthrough complete. Try Sneak, Swap Order, Rewind Time, or Prove It Yourself!');
  } catch (e) {
    setCap(`Tour paused: ${e.message}`);
  }
}

async function init() {
  verdicts = await (await fetch('./verdicts.json')).json();
  initChipMap();

  try {
    const info = await apiFetch('/api/info');
    bridgeConnected = true;
    bridgeModeLabel = info.mode || 'LOCAL EMULATOR';
    setModeBadge(bridgeModeLabel);
    readOnly = Boolean(info.readOnly);
    bridgeFp = info.fingerprint || '';
    bridgeDevId = info.deviceId || '';
    if (info.enrolled) {
      $('fp-pill').textContent = bridgeFp || 'enrolled';
      try {
        await refreshBridgeStatus();
      } catch (e) {
        updateControlsForState('Offline', 0, 0, null);
        updateHwStrip(null);
        $('hw-strip-detail').textContent = `Bridge connected, device unreachable (${e.message}). Click "Try Playable Toy" to test offline or reconnect the board.`;
      }
    } else {
      $('fp-pill').textContent = 'not enrolled';
      updateHwStrip(null);
    }
    if (!judgeAutoplay) {
      switchScreen('playground');
    }
  } catch {
    bridgeConnected = false;
    const simInfo = await sim.init();
    setModeBadge('SIMULATED');
    $('fp-pill').textContent = simInfo.fingerprint;
    $('cap-pill').textContent = `${simInfo.remainingTotalBudget} / 82`;
    updateHwStrip(null);
  }

  $('mode-toggle-btn')?.addEventListener('click', async () => {
    $('qr-card')?.classList.add('hidden');
    $('latest-ticket-link')?.classList.add('hidden');
    $('gotcha-card')?.classList.add('hidden');
    if (mode === 'SIMULATED' && bridgeConnected) {
      setModeBadge(bridgeModeLabel);
      currentBundle = null;
      $('ticket-queue').innerHTML = '';
      await refreshBridgeStatus().catch((e) => alert(e.message));
    } else {
      if (!sim.descriptor) await sim.init();
      setModeBadge('SIMULATED');
      currentBundle = null;
      $('ticket-queue').innerHTML = '';
      $('fp-pill').textContent = sim.descriptor.fingerprint || 'sim';
      updateControlsForState(sim.state || 'Idle', sim.epoch || 0, sim.accepted?.length || 0, sim.capacityBudget);
      updateHwStrip(null);
    }
  });

  $('btn-ping-board')?.addEventListener('click', () => {
    refreshBridgeStatus().catch((e) => alert(e.message));
  });

  $('btn-live-trap')?.addEventListener('click', async () => {
    try {
      const r = await apiFetch('/api/probe/live-trap', { method: 'POST', body: '{}' });
      $('hw-strip-detail').textContent =
        `Sv32 MMU Trap #${r.traps_caught || 1}: PID ${r.attacker_pid} faulted at ${r.fault_va} | Keystore denied=${r.keystore_denied} | I2C denied=${r.i2c_denied} | Epoch ${r.epoch} INTACT (OLED updated!)`;
    } catch (e) {
      alert(e.message);
    }
  });

  $('btn-export-latest')?.addEventListener('click', async () => {
    try {
      const ep = Math.max(1, lastBoardEpoch);
      const exp = await apiFetch(`/api/epoch/export?epoch=${ep}`);
      currentBundle = {
        device_public_key: exp.device_public_key,
        epoch_open: exp.epoch_open,
        accepted: exp.accepted,
        receipts: exp.receipts,
        close: exp.close,
      };
      $('dice-box').textContent = `Epoch ${ep} loaded | beacon: ${String(exp.close.body.beacon).slice(0, 20)}...`;
      $('ticket-queue').innerHTML = '';
      for (const row of exp.accepted) {
        $('ticket-queue').appendChild(renderTicketRow(row.sequence, 'user', '(encrypted plaintext sealed)', row.tx_id, row.final_position));
      }
      updateControlsForState('Closed', ep, exp.accepted.length, null);
      await runMalloryAction('honest');
    } catch (e) {
      alert(e.message);
    }
  });

  $('btn-copy-token')?.addEventListener('click', async () => {
    if (!latestToken) return;
    try {
      await navigator.clipboard.writeText(latestToken);
      $('btn-copy-token').textContent = 'Copied!';
      setTimeout(() => { $('btn-copy-token').textContent = 'Copy GO1 Token'; }, 1500);
    } catch {
      $('piy-token').value = latestToken;
    }
  });

  // Tabs
  document.querySelectorAll('.tab-btn').forEach((b) => {
    b.addEventListener('click', () => switchScreen(b.dataset.screen));
  });
  $('tour-start-btn').addEventListener('click', () => switchScreen('playground'));
  $('tour-autoplay-btn').addEventListener('click', startJudgeWalkthrough);
  $('judge-stop').addEventListener('click', () => {
    if (judgeTimer) clearTimeout(judgeTimer);
    $('judge-banner').classList.add('hidden');
  });

  // Sound & Motion toggles
  $('sound-toggle').addEventListener('click', () => {
    soundEnabled = !soundEnabled;
    $('sound-toggle').textContent = `Sound: ${soundEnabled ? 'ON' : 'OFF'}`;
  });
  $('motion-toggle').addEventListener('click', () => {
    document.body.classList.toggle('reduced-motion');
    const rm = document.body.classList.contains('reduced-motion');
    $('motion-toggle').textContent = `Motion: ${rm ? 'REDUCED' : 'AUTO'}`;
  });

  // Playground actions
  $('btn-open').addEventListener('click', () => doOpenEpoch().catch((e) => alert(e.message)));
  $('btn-send').addEventListener('click', () =>
    doSendNote($('note-user').value, $('note-msg').value || 'hello').catch((e) => alert(e.message))
  );
  $('btn-fill-sample').addEventListener('click', async () => {
    try {
      await doSendNote('alice', 'first coffee note');
      await doSendNote('bob', 'second sandwich note');
      await doSendNote('carol', 'third pastry note');
    } catch (e) {
      alert(e.message);
    }
  });
  $('btn-close').addEventListener('click', () => doCloseEpoch().catch((e) => alert(e.message)));

  $('atk-honest').addEventListener('click', () => runMalloryAction('honest'));
  $('atk-omit').addEventListener('click', () => runMalloryAction('omit'));
  $('atk-inject').addEventListener('click', () => runMalloryAction('inject'));
  $('atk-reorder').addEventListener('click', () => runMalloryAction('reorder'));
  $('atk-rewind').addEventListener('click', () => runMalloryAction('rewind'));
  $('atk-withhold').addEventListener('click', () => runMalloryAction('withhold'));
  $('atk-wrong-device').addEventListener('click', () => runMalloryAction('wrong_device'));

  $('btn-slash-bond')?.addEventListener('click', async () => {
    const btn = $('btn-slash-bond');
    const status = $('slash-status');
    if (!currentBundle) return;
    const deviceId = bridgeDevId || currentBundle.device_public_key?.device_id;
    const epoch = Number(
      currentBundle.close?.body?.epoch ?? currentBundle.epoch_open?.body?.epoch ?? 0,
    );
    const ordered = (currentBundle.accepted || []).map((a) => a.tx_id);
    let payload;
    if (lastCaughtCode === 'REORDERING' && ordered.length >= 2) {
      // tx_id_a canonically sorts before tx_id_b (GO-ORD-v2), yet it executed later.
      payload = { kind: 'reorder', device_id: deviceId, epoch, tx_id_a: ordered[0], tx_id_b: ordered[1] };
    } else {
      payload = { kind: 'stake', device_id: deviceId };
    }
    btn.disabled = true;
    if (status) status.textContent = `submitting on-chain ${payload.kind} via cast...`;
    try {
      const r = await apiFetch('/api/slash', { method: 'POST', body: JSON.stringify(payload) });
      const summary = String(r.cast || JSON.stringify(r)).slice(0, 140);
      if (status) status.textContent = `on-chain ${payload.kind}: ${summary}`;
      $('gotcha-raw').textContent = `${$('gotcha-raw').textContent}\n\n=== on-chain slash (${payload.kind}) ===\n${JSON.stringify(r, null, 2)}`;
    } catch (e) {
      if (status) status.textContent = `slash failed: ${e.message}`;
    } finally {
      btn.disabled = false;
    }
  });

  $('btn-download-bundle').addEventListener('click', () => {
    if (!currentBundle) return;
    const blob = new Blob([JSON.stringify(currentBundle, null, 2)], { type: 'application/json' });
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = `glass-order-epoch-${currentBundle.close.body.epoch}.json`;
    a.click();
  });

  // Secret keyword "mallory" unlocks extra attack buttons
  let keyBuf = '';
  window.addEventListener('keydown', (e) => {
    if (e.target && ['INPUT', 'TEXTAREA'].includes(e.target.tagName)) return;
    keyBuf = (keyBuf + e.key.toLowerCase()).slice(-7);
    if (keyBuf === 'mallory') {
      $('evil-secret-panel').classList.remove('hidden');
    }
  });

  // Prove It Yourself handlers
  $('piy-pin-fp').addEventListener('click', () => {
    pinnedFp = $('fp-pill').textContent.trim();
    localStorage.setItem('glass_pinned_fp', pinnedFp);
    $('piy-output').textContent = `Pinned fingerprint in browser: [${pinnedFp}]`;
  });
  $('piy-verify-token').addEventListener('click', async () => {
    const tok = $('piy-token').value.trim();
    if (!tok) return;
    const saved = pinnedFp || localStorage.getItem('glass_pinned_fp') || '';
    const extra = currentBundle
      ? {
          'device_public_key.json': currentBundle.device_public_key,
          'close.json': currentBundle.close,
          'accepted.json': currentBundle.accepted,
          'executed_block.json': { executed_tx_ids: currentBundle.accepted.map((a) => a.tx_id) },
        }
      : {};
    const vr = await verifyStandaloneReceipt(tok, extra, { pinnedFingerprint: saved || undefined });
    $('piy-output').textContent = vr.lines.join('\n');
  });

  for (const [btnId, path] of [
    ['piy-load-valid', 'evidence/valid'],
    ['piy-load-omission', 'evidence/omission'],
    ['piy-load-withheld', 'evidence/prev_close_missing'],
  ]) {
    $(btnId).addEventListener('click', async () => {
      const fMap = await fetchBundleFromRepo(path);
      const vr = await verifyBundle(fMap);
      $('piy-output').textContent = `=== ${path} ===\n${vr.lines.join('\n')}`;
    });
  }

  $('piy-files').addEventListener('change', async (ev) => {
    const map = { receipts: [] };
    for (const file of ev.target.files) {
      const txt = await file.text();
      if (file.name.match(/^\d+\.json$/)) {
        map.receipts.push([file.name, JSON.parse(txt)]);
      } else {
        map[file.name] = JSON.parse(txt);
      }
    }
    const vr = await verifyBundle(map);
    $('piy-output').textContent = vr.lines.join('\n');
  });

  // Problems (The Edge) harnesses (Screen 5)
  $('prob-silence')?.addEventListener('click', () => {
    const out = [
      '[SIMULATED SILENCE HARNESS]',
      '1. User encrypts note locally (512B cell prepared).',
      '2. Host drops cell before delivering over USB HID / TCP.',
      '-> Outcome: SILENCE (no GO1 receipt exists; indistinguishable from unplugged cable or network failure).',
      '-> What moves the edge: Adding a secondary ingress relay only moves pre-delivery silence one hop out to (user -> ingress relay).',
    ].join('\n');
    $('prob-output').textContent = out;
    showGotcha('SILENCE', { ok: false, lines: out.split('\n') });
  });
  $('prob-evil-emu')?.addEventListener('click', async () => {
    const fMap = await fetchBundleFromRepo('evidence/valid');
    const vrTofu = await verifyBundle(fMap);
    const vrPinned = await verifyBundle(fMap, { expectDeviceId: '11'.repeat(32) });
    $('prob-output').textContent = `[FIRST-CONTACT FAILING CASE vs OUT-OF-BAND PIN]\n` +
      `1) Under TOFU (verifying against key reported over host wire): ALL CHECKS PASS (${vrTofu.ok})!\n` +
      `   "Evidence alone cannot tell Real Box from Evil Emulator #2."\n` +
      `2) With Out-of-Band OLED / 2nd-Console Pin (expect 1111... != ${fMap['device_public_key.json'].device_id.slice(0, 12)}...):\n` +
      `${vrPinned.lines.join('\n')}`;
    showGotcha('DEVICE_NOT_ENROLLED', vrPinned, 'Evidence alone under TOFU passes both boxes; only out-of-band OLED / console pin catches Evil Emulator.');
  });
  $('prob-self-report')?.addEventListener('click', () => {
    $('prob-output').textContent = [
      '[PROBLEM 6: SELF-REPORT]',
      'A device cannot testify to its own build, boot state, or silicon:',
      '  - build_id is INFO SELF-REPORTED (not hardware-attested against modified UF2s).',
      '  - boot_report_hash is UNMEASURED (0x00*32; boot0/boot1 lack runtime PCR/measurement registers).',
      '  - Dabao boot1 runs DEVELOPER MODE (custodian with USB boot key can reflash dev images).',
      '-> What moves the edge: publishing exact apps.uf2 SHA-256 digests + reproducible builds + honest INFO labels.',
    ].join('\n');
  });
  $('prob-reboot-time')?.addEventListener('click', () => {
    $('prob-output').textContent = [
      '[TIME / REBOOT-LOOP HARNESS (device-logical ms)]',
      'Boot 1: open 6,000ms -> superblock persists accumulated_open_ms = 6,000ms.',
      'Boot 2 (power cycle resets monotonic uptime to 0): advance 3,500ms -> accumulated = 9,500ms (< 10,000ms max).',
      'Boot 3 (power cycle resets uptime to 0): advance 600ms -> accumulated = 10,100ms > max_window_ms (10,000ms).',
      '-> Device refuses acceptances (EpochWindowExpired); host must close.',
      '-> What moves the edge: Chip tracks uptime while powered; if the operator pulls power for 3 hours, the chip measures 0ms offline.',
    ].join('\n');
  });
  $('prob-goto-chip')?.addEventListener('click', () => switchScreen('chip'));

  initGuidedRun();

  if (judgeAutoplay) {
    startJudgeWalkthrough();
  }
}

function renderLedgerRow(col1, col2, col3) {
  const row = document.createElement('div');
  row.className = 'ledger-row';
  row.style.padding = '6px 0';
  row.style.borderBottom = '1px solid rgba(128,128,128,0.2)';
  const b = document.createElement('strong');
  b.textContent = `[${String(col1)}] `;
  const tag = document.createElement('span');
  tag.textContent = `${String(col2)} — `;
  const desc = document.createElement('span');
  desc.textContent = String(col3);
  row.appendChild(b);
  row.appendChild(tag);
  row.appendChild(desc);
  return row;
}

async function initGuidedRun() {
  const banner = $('guided-posture-banner');
  if (banner) {
    banner.textContent =
      'PLATFORM_POSTURE: DEVELOPER MODE: anyone with USB can replace this firmware (self-reported; a reflashed device can omit or lie)';
  }
  const claimsHost = $('guided-claims-list');
  const chipHost = $('guided-chip-map');
  const limitsHost = $('guided-limits-list');
  if (!claimsHost && !chipHost && !limitsHost) return;
  try {
    const resp = await fetch('../evidence/ledger.json');
    if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
    const ledger = await resp.json();
    if (claimsHost) {
      claimsHost.replaceChildren(
        ...(ledger.entries || []).map((e) => renderLedgerRow(e.id, e.label, e.claim))
      );
    }
    if (chipHost) {
      chipHost.replaceChildren(
        ...(ledger.silicon || []).map((s) => renderLedgerRow(s.block, s.status, s.reason))
      );
    }
    if (limitsHost) {
      limitsHost.replaceChildren(
        ...(ledger.limits || []).map((l) => renderLedgerRow(l.id, l.label, `${l.title}: ${l.detail}`))
      );
    }
  } catch (err) {
    if (claimsHost) {
      claimsHost.textContent = `Ledger unavailable over current origin (${err?.message || err}); open via local HTTP server.`;
    }
  }
}

init();
