/**
 * Glass Order operator console.
 *
 * Local-only, no build step, no dependencies beyond the repo's own verifier and
 * the in-browser simulation. Device/user controlled strings are rendered with
 * textContent or createTextNode only: this file contains no HTML string writes.
 */

import {
  encodeReceiptTokenB64Url,
  verifyBundle,
  verifyStandaloneReceipt,
} from '../verifier/js/glass_verify.mjs';
import { SimOrderer } from './sim_orderer.mjs';

const $ = (id) => document.getElementById(id);

const SCREENS = ['overview', 'epoch', 'submit', 'receipts', 'verify', 'diagnostics', 'demo', 'settings'];
const SCREEN_SET = new Set(SCREENS);

const MAX_INTENTS_PER_EPOCH = 64;
// firmware/ordererd/src/rram_storage.rs: CLOSE_RESERVE_SLOTS = 18 (seal + close frames).
const CLOSE_RESERVE_SLOTS = 18;
const MAX_MESSAGE_BYTES = 64;

const ORDERER_LABELS = {
  Uninitialized: 'UNINITIALIZED',
  Idle: 'READY',
  Open: 'OPEN',
  Sealing: 'SEALING',
  Closed: 'CLOSED',
  Full: 'FULL',
  SafeReadOnly: 'SAFE READ-ONLY',
};

const hashParams = new URLSearchParams(window.location.hash.replace(/^#/, ''));
let bridgeToken = hashParams.get('token') || '';
if (bridgeToken) {
  sessionStorage.setItem('glass_bridge_token', bridgeToken);
  const cleanHash = window.location.hash
    .replace(/([#&])token=[^&]*/g, '$1')
    .replace(/^[#&]+|[#&]+$/g, '');
  history.replaceState(
    null,
    '',
    window.location.pathname + window.location.search + (cleanHash ? `#${cleanHash}` : ''),
  );
} else {
  bridgeToken = sessionStorage.getItem('glass_bridge_token') || '';
}

const state = {
  screen: 'overview',
  mode: 'DISCONNECTED', // DISCONNECTED | SIMULATION | LOCAL EMULATOR | REAL BOARD
  bridgeConnected: false,
  bridgeLabel: '',
  link: 'DISCONNECTED',
  readOnly: false,
  clientLock: false,
  locked: false,
  fingerprint: '',
  deviceId: '',
  buildId: '',
  status: null,
  lastSeenAt: 0,
  lastError: '',
  events: [],
  eventSeq: 0,
  pinnedFp: localStorage.getItem('glass_pinned_fp') || '',
  pinMethod: localStorage.getItem('glass_pin_method') || '',
  sim: new SimOrderer(),
  simReady: false,
  currentOpen: null,
  currentBundle: null,
  latestToken: '',
  latestReceipt: null,
  nextNonce: 1,
  receiptRows: [],
  selectedReceiptKey: '',
  closeStage: 'IDLE',
  submitStage: 'READY',
  primary: { label: 'Refresh Status', action: 'refresh', hint: '' },
  refreshMs: Number(localStorage.getItem('glass_refresh_ms') || 5000),
  judgeAutoplay: new URLSearchParams(window.location.search).get('judge') === '1',
  capabilities: { loaded: false, ledger: null, currentBuildMatch: false },
};

let pollTimer = null;
let ageTimer = null;
let judgeTimer = null;

/* ------------------------------------------------------------------ */
/* small DOM helpers (safe by construction)                            */
/* ------------------------------------------------------------------ */

function setText(id, value) {
  const el = $(id);
  if (el) el.textContent = value === undefined || value === null || value === '' ? '—' : String(value);
}

function makeEl(tag, className, text) {
  const el = document.createElement(tag);
  if (className) el.className = className;
  if (text !== undefined && text !== null) el.textContent = String(text);
  return el;
}

function setBadge(id, text, tone) {
  const el = $(id);
  if (!el) return;
  el.textContent = String(text);
  el.className = 'badge' + (tone ? ` ${tone}` : '');
}

function shortHex(value, len = 12) {
  const s = String(value || '');
  if (!s) return '—';
  return s.length > len ? `${s.slice(0, len)}…` : s;
}

function shortFingerprint(fp) {
  const s = String(fp || '').trim();
  if (!s) return '—';
  if (s.includes(' ')) {
    const words = s.split(/\s+/).filter(Boolean);
    return words.length > 2 ? `${words.slice(0, 2).join(' ')} …` : s;
  }
  return s.length > 16 ? `${s.slice(0, 16)}…` : s;
}

function formatAge(ms) {
  if (!ms || ms < 0) return '—';
  const sec = Math.round(ms / 1000);
  if (sec < 2) return 'just now';
  if (sec < 60) return `${sec}s ago`;
  const min = Math.round(sec / 60);
  if (min < 60) return `${min}m ago`;
  return `${Math.round(min / 60)}h ago`;
}

function localTimeStamp() {
  try {
    return new Date().toLocaleTimeString([], { hour12: false });
  } catch {
    return '--:--:--';
  }
}

/* ------------------------------------------------------------------ */
/* event activity                                                      */
/* ------------------------------------------------------------------ */

function pushEvent(category, stateLabel, detail) {
  state.eventSeq += 1;
  state.events.unshift({
    seq: state.eventSeq,
    at: localTimeStamp(),
    category: String(category),
    state: String(stateLabel),
    detail: String(detail),
  });
  if (state.events.length > 60) state.events.length = 60;
  renderEvents();
  setText('ov-last-event', `${state.events[0].category} · ${state.events[0].state}`);
}

function eventItem(ev) {
  const li = makeEl('li', 'event-item');
  li.appendChild(makeEl('span', 'event-time', ev.at));
  li.appendChild(makeEl('span', 'event-seq', `#${ev.seq}`));
  li.appendChild(makeEl('span', 'event-cat', ev.category));
  li.appendChild(makeEl('span', 'event-detail', `${ev.state} — ${ev.detail}`));
  return li;
}

function renderEvents() {
  const list = $('ov-activity');
  const empty = $('ov-activity-empty');
  const diag = $('dg-events');
  const diagEmpty = $('dg-events-empty');
  if (list) list.replaceChildren(...state.events.map(eventItem));
  if (empty) empty.classList.toggle('hidden', state.events.length > 0);
  if (diag) diag.replaceChildren(...state.events.map(eventItem));
  if (diagEmpty) diagEmpty.classList.toggle('hidden', state.events.length > 0);
}

/* ------------------------------------------------------------------ */
/* API client: structured errors, content-type aware, abort timeout    */
/* ------------------------------------------------------------------ */

class BridgeError extends Error {
  constructor(message, info) {
    super(message);
    this.name = 'BridgeError';
    this.info = info || {};
    this.kind = (info && info.kind) || 'unknown';
    this.status = (info && info.status) || 0;
  }
}

// #region apiFetch
async function apiFetch(path, opts = {}) {
  const { timeoutMs = 15000, ...rest } = opts || {};
  const headers = new Headers(rest.headers || {});
  // The bearer token is only ever sent as a header on same-origin requests.
  if (bridgeToken) headers.set('Authorization', `Bearer ${bridgeToken}`);
  if (rest.body && !headers.has('Content-Type')) headers.set('Content-Type', 'application/json');

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);

  let res;
  try {
    res = await fetch(path, {
      ...rest,
      headers,
      signal: controller.signal,
      credentials: 'same-origin',
    });
  } catch (err) {
    clearTimeout(timer);
    const aborted = Boolean(err && err.name === 'AbortError');
    return {
      ok: false,
      status: 0,
      kind: aborted ? 'timeout' : 'network',
      error: aborted
        ? `Request timed out after ${timeoutMs}ms`
        : `Network error: ${(err && err.message) || err}`,
      data: null,
      rawText: '',
      contentType: '',
    };
  }
  clearTimeout(timer);

  const contentType = (
    res.headers && typeof res.headers.get === 'function'
      ? res.headers.get('content-type') || ''
      : ''
  ).toLowerCase();

  let rawText = '';
  try {
    rawText = await res.text();
  } catch {
    rawText = '';
  }
  const trimmed = rawText.trim();

  let data = null;
  let parseFailed = false;
  if (trimmed) {
    const looksJson = trimmed.startsWith('{') || trimmed.startsWith('[');
    if (contentType.includes('json') || looksJson) {
      try {
        data = JSON.parse(trimmed);
      } catch {
        parseFailed = true;
      }
    } else {
      parseFailed = true;
    }
  }

  if (!res.ok) {
    const fromJson =
      data && typeof data === 'object' && data.error ? String(data.error) : '';
    const message = fromJson || (trimmed ? trimmed.slice(0, 300) : `HTTP ${res.status} with an empty body`);
    return {
      ok: false,
      status: res.status,
      kind: 'http',
      error: message,
      data,
      rawText,
      contentType,
    };
  }

  if (parseFailed) {
    return {
      ok: false,
      status: res.status,
      kind: 'parse',
      error: `Response was not valid JSON (content-type: ${contentType || 'missing'})`,
      data: null,
      rawText,
      contentType,
    };
  }

  return { ok: true, status: res.status, kind: 'ok', error: null, data, rawText, contentType };
}
// #endregion apiFetch

async function apiJson(path, opts) {
  const res = await apiFetch(path, opts);
  if (!res.ok) throw new BridgeError(res.error || `HTTP ${res.status}`, res);
  return res.data;
}

/* ------------------------------------------------------------------ */
/* mode, header, read-only                                             */
/* ------------------------------------------------------------------ */

function setMode(next) {
  state.mode = next;
  const badge = $('mode-badge');
  if (!badge) return;
  badge.textContent = next;
  badge.className = 'mode-badge ' + (
    next === 'REAL BOARD' ? 'is-real'
      : next === 'LOCAL EMULATOR' ? 'is-local'
        : next === 'SIMULATION' ? 'is-sim' : 'is-off'
  );
}

function pinStateLabel() {
  if (!state.pinnedFp) return { text: 'UNPINNED', tone: 'muted' };
  if (!state.fingerprint && !state.deviceId) return { text: 'PINNED (DEVICE OFFLINE)', tone: 'pending' };
  if (!pinMatchesDevice(state.pinnedFp)) return { text: 'PIN MISMATCH', tone: 'bad' };
  if (state.pinMethod === 'TOFU') return { text: 'TOFU (DEVELOPMENT)', tone: 'warn' };
  return { text: 'PINNED (MANUAL)', tone: 'ok' };
}

function pinMatchesDevice(expected) {
  return fingerprintMatches(expected, state.fingerprint) || fingerprintMatches(expected, state.deviceId);
}

function renderPinState() {
  const pin = pinStateLabel();
  for (const id of ['fp-pin-state', 've-pin-state', 'set-pin-state', 'dg-pinning']) {
    setBadge(id, pin.text, pin.tone);
  }
  const note = $('set-pin-note');
  if (note) {
    note.textContent = state.pinnedFp
      ? `Pinned: ${shortFingerprint(state.pinnedFp)} · method: ${state.pinMethod || 'MANUAL'}`
      : 'No fingerprint pinned in this browser.';
  }
  const err = $('ve-pin-error');
  if (err && state.pinError) {
    err.textContent = state.pinError;
    err.classList.remove('hidden');
  }
}

function ordererLabel() {
  const st = state.status && state.status.state;
  return ORDERER_LABELS[st] || 'UNKNOWN';
}

function renderHeader() {
  const pin = pinStateLabel();
  setText('fp-short', shortFingerprint(state.fingerprint || state.deviceId));
  setBadge('fp-pin-state', pin.text, pin.tone);
  setText('link-state', state.link);
  setText('last-seen', state.lastSeenAt ? `last seen ${formatAge(Date.now() - state.lastSeenAt)}` : 'last seen —');
  setText('build-id', shortHex(state.buildId, 12));
  setText('hd-epoch', state.status ? String(state.status.epoch) : '—');
  setText('hd-state', ordererLabel());
  setText(
    'hd-rram-remaining',
    state.status ? `${state.status.remaining_intent_capacity} intents` : '—',
  );
  setText('hd-rram-reserved', `reserved close slots ${CLOSE_RESERVE_SLOTS}`);
  setText(
    'hd-owc',
    state.status ? `${state.status.counter_mode} · ${state.status.counter_value}` : '—',
  );
  // OLED/BIO are not part of the signed status statement; never claim them.
  setText('hd-oled', state.status ? 'NO TELEMETRY' : 'UNAVAILABLE');
  setText('hd-bio', state.status ? 'NO TELEMETRY' : 'UNAVAILABLE');

  const linkEl = $('link-state');
  if (linkEl) {
    linkEl.className = 'value ' + (
      state.link === 'CONNECTED' ? 'tone-success'
        : state.link === 'STALE' ? 'tone-warning' : 'tone-muted'
    );
  }
  setMode(state.mode);
}

function applyReadOnly() {
  state.locked = Boolean(state.readOnly || state.clientLock);
  const badge = $('readonly-badge');
  if (badge) badge.classList.toggle('hidden', !state.locked);
  document.body.classList.toggle('is-readonly', state.locked);
  updateMutability();
}

/* ------------------------------------------------------------------ */
/* tabs: ARIA tabs, roving tabindex, arrow keys, focus management       */
/* ------------------------------------------------------------------ */

function tabButtons() {
  return Array.from(document.querySelectorAll('.navtab'));
}

function switchScreen(name, opts = {}) {
  const target = SCREEN_SET.has(name) ? name : 'overview';
  state.screen = target;
  for (const btn of tabButtons()) {
    const active = btn.dataset.screen === target;
    btn.setAttribute('aria-selected', active ? 'true' : 'false');
    btn.tabIndex = active ? 0 : -1;
    if (active && opts.focusTab) btn.focus();
  }
  for (const section of document.querySelectorAll('.screen')) {
    section.hidden = section.id !== `panel-${target}`;
  }
  if (location.hash !== `#${target}`) {
    try {
      history.replaceState(null, '', `#${target}`);
    } catch {
      /* ignore hash write failures in file:// contexts */
    }
  }
  if (target === 'receipts') renderReceipts();
  if (target === 'diagnostics') renderDiagnostics();
  if (target === 'overview') renderOverview();
  if (target === 'epoch') renderEpochScreen();
}

function initTabs() {
  const buttons = tabButtons();
  for (const btn of buttons) {
    btn.addEventListener('click', () => switchScreen(btn.dataset.screen));
    btn.addEventListener('keydown', (ev) => {
      const index = buttons.indexOf(btn);
      let next = null;
      if (ev.key === 'ArrowDown' || ev.key === 'ArrowRight') next = (index + 1) % buttons.length;
      else if (ev.key === 'ArrowUp' || ev.key === 'ArrowLeft') next = (index - 1 + buttons.length) % buttons.length;
      else if (ev.key === 'Home') next = 0;
      else if (ev.key === 'End') next = buttons.length - 1;
      if (next === null) return;
      ev.preventDefault();
      switchScreen(buttons[next].dataset.screen, { focusTab: true });
    });
  }
  document.addEventListener('click', (ev) => {
    const link = ev.target && ev.target.closest ? ev.target.closest('[data-goto]') : null;
    if (!link) return;
    ev.preventDefault();
    switchScreen(link.getAttribute('data-goto'));
  });
}

/* ------------------------------------------------------------------ */
/* status application                                                  */
/* ------------------------------------------------------------------ */

function promoteMode() {
  const label = String(state.bridgeLabel || '').toUpperCase();
  return label.includes('REAL') ? 'REAL BOARD' : 'LOCAL EMULATOR';
}

function applyStatus(body, meta = {}) {
  if (!body) return;
  state.status = body;
  state.mode = meta.mode || state.mode;
  state.fingerprint = meta.fingerprint || state.fingerprint;
  state.deviceId = meta.deviceId || body.device_id || state.deviceId;
  state.buildId = body.build_id || state.buildId;
  state.lastSeenAt = Date.now();
  state.link = meta.mode === 'SIMULATION' ? 'SIMULATION' : 'CONNECTED';
  renderHeader();
  renderOverview();
  renderEpochScreen();
  renderDiagnostics();
  renderPinState();
  updateMutability();
}

function setLinkLost(reason) {
  state.link = 'DISCONNECTED';
  state.lastError = reason;
  renderHeader();
  renderOverview();
  if (reason) pushEvent('LINK', 'ERROR', reason);
}

async function refreshStatus(options = {}) {
  const silent = Boolean(options.silent);
  if (state.mode === 'SIMULATION') {
    await applySimStatus();
    return true;
  }
  if (!state.bridgeConnected) {
    setLinkLost('');
    setText('epoch-state-msg', 'No bridge connection. Use Settings for the board, or Demo Lab for the labelled simulation.');
    return false;
  }
  const res = await apiFetch('/api/status', { method: 'GET', timeoutMs: 8000 });
  if (!res.ok) {
    setLinkLost(res.error);
    const msg = $('epoch-state-msg');
    if (msg) {
      msg.dataset.state = 'error';
      msg.textContent = `Status request failed (${res.kind}): ${res.error}`;
    }
    const rcErr = $('rc-error');
    if (rcErr && !silent) {
      rcErr.textContent = `Status request failed: ${res.error}`;
      rcErr.classList.remove('hidden');
    }
    return false;
  }
  const payload = res.data || {};
  const body = payload.status && payload.status.body ? payload.status.body : null;
  state.fingerprint = payload.fingerprint || state.fingerprint;
  if (body && body.device_id) state.deviceId = body.device_id;
  if (body) {
    applyStatus(body, { mode: promoteMode(), fingerprint: state.fingerprint, deviceId: state.deviceId });
  }
  const msg = $('epoch-state-msg');
  if (msg) {
    msg.dataset.state = 'ok';
    msg.textContent = `Status read at ${localTimeStamp()} from ${state.mode}.`;
  }
  const rcErr = $('rc-error');
  if (rcErr) rcErr.classList.add('hidden');
  if (!silent) pushEvent('STATUS', 'READ', `epoch ${body ? body.epoch : '—'} · ${ordererLabel()}`);
  if (!state.capabilities.loaded) initChipMap().catch(() => {});
  updatePrimaryAction();
  return true;
}

async function ensureSim() {
  if (state.simReady) return state.sim;
  await state.sim.init();
  state.simReady = true;
  return state.sim;
}

async function applySimStatus() {
  const sim = await ensureSim();
  const stmt = await sim.status();
  applyStatus(stmt.body, {
    mode: 'SIMULATION',
    fingerprint: sim.fingerprint,
    deviceId: sim.deviceId ? Array.from(sim.deviceId).map((b) => b.toString(16).padStart(2, '0')).join('') : '',
  });
}

/* ------------------------------------------------------------------ */
/* overview + primary action                                           */
/* ------------------------------------------------------------------ */

function renderOverview() {
  const st = state.status;
  setText('ov-device', state.link === 'CONNECTED' ? 'CONNECTED' : state.link);
  setText('ov-mode', state.mode);
  setText('ov-orderer', ordererLabel());
  setText('ov-epoch', st ? String(st.epoch) : '—');

  const staleNote = $('ov-stale-note');
  if (staleNote) {
    const age = state.lastSeenAt ? Date.now() - state.lastSeenAt : 0;
    const stale = state.lastSeenAt > 0 && age > Math.max(3 * state.refreshMs, 15000);
    staleNote.textContent = !state.lastSeenAt
      ? 'not polled'
      : stale ? `STALE — ${formatAge(age)}` : `fresh — ${formatAge(age)}`;
    staleNote.className = 'badge ' + (!state.lastSeenAt ? 'muted' : stale ? 'warn' : 'ok');
  }

  setText('ov-accepted', st ? String(st.accepted_count) : '—');
  setText('ov-accepted-cap', `of ${MAX_INTENTS_PER_EPOCH} per-epoch capacity`);
  setText('ov-rram-remaining', st ? String(st.remaining_intent_capacity) : '—');
  setText('ov-rram-reserved', String(CLOSE_RESERVE_SLOTS));
  setText('ov-owc', st ? `${st.counter_mode} · ${st.counter_value}` : '—');
  setText('ov-last-seq', st ? String(st.next_sequence) : '—');
  setText('ov-root', st ? shortHex(st.transcript_root, 16) : '—');

  setText('ov-h-orderer', st ? ordererLabel() : 'UNKNOWN');
  setText('ov-h-hostlink', state.link === 'CONNECTED' ? 'UP' : state.bridgeConnected ? 'DEGRADED' : 'DOWN');
  setText('ov-h-keystore', state.lastProbe ? `probe result — denied: ${state.lastProbe.keystore_denied ?? 'not reported'}` : 'NOT PROBED');
  setText('ov-h-owc', st ? `read ok · ${st.counter_value}` : 'NO TELEMETRY');
  setText('ov-h-rram', st ? `epoch ${st.epoch} · ${st.remaining_intent_capacity} intents left` : 'NO TELEMETRY');
  setText('ov-h-trng', st ? 'REPORTED AT OPEN ONLY' : 'NO TELEMETRY');
  setText('ov-h-bio', st ? 'NO TELEMETRY IN STATUS' : 'NO TELEMETRY');
  setText('ov-h-panel', st ? 'NO TELEMETRY IN STATUS' : 'NO TELEMETRY');
  setText('ov-h-oled', st ? 'NO TELEMETRY IN STATUS' : 'NO TELEMETRY');

  const warnings = [];
  if (st && st.rollback_detected) {
    warnings.push('ROLLBACK DETECTED — the device reports a rollback. Treat this epoch as suspect and export before any further mutation.');
  }
  if (state.pinnedFp && (state.fingerprint || state.deviceId) && !pinMatchesDevice(state.pinnedFp)) {
    warnings.push('PIN MISMATCH — the connected device does not match the fingerprint pinned in this browser.');
  }
  if (st && st.provisioned === false) {
    warnings.push('Device reports itself as UNPROVISIONED. Confirm this is the intended board.');
  }
  const warnEl = $('ov-warning');
  if (warnEl) {
    warnEl.textContent = warnings.join(' ');
    warnEl.classList.toggle('hidden', warnings.length === 0);
  }

  const setup = $('ov-setup');
  if (setup) setup.classList.toggle('hidden', !state.bridgeConnected || Boolean(state.fingerprint));
  updatePrimaryAction();
}

function updatePrimaryAction() {
  const st = state.status;
  const label = ordererLabel();
  let primary = { label: 'Read Device Status', action: 'refresh', hint: 'Connect a board from Settings, or run the labelled simulation in Demo Lab.' };

  if (state.locked) {
    primary = { label: 'Export Evidence', action: 'export', hint: 'Mutations are locked in this browser (READ-ONLY).' };
  } else if (state.mode === 'DISCONNECTED') {
    primary = { label: 'Open Settings', action: 'settings', hint: 'No board connected. Demo Lab runs a simulation that never touches a device.' };
  } else if (!st) {
    primary = { label: 'Read Device Status', action: 'refresh', hint: 'Connected bridge; read the signed status before mutating.' };
  } else if (label === 'READY' || label === 'CLOSED') {
    primary = { label: 'Open Epoch', action: 'open', hint: 'The orderer is ready for a new epoch.' };
  } else if (label === 'OPEN') {
    primary = Number(st.remaining_intent_capacity) > 0
      ? { label: 'Submit Intent', action: 'submit', hint: 'Epoch is open and accepts intents.' }
      : { label: 'Close Epoch', action: 'close', hint: 'Epoch capacity reached; close to seal the order.' };
  } else if (label === 'SEALING') {
    primary = { label: 'Refresh Status', action: 'refresh', hint: 'Device is sealing; wait for its close response.' };
  } else if (label === 'SAFE READ-ONLY') {
    primary = { label: 'Export Evidence', action: 'export', hint: 'Device is in safe read-only state; mutations are refused.' };
  } else if (label === 'FULL') {
    primary = { label: 'Export Evidence', action: 'export', hint: 'RRAM is full; export and archive this epoch.' };
  }

  state.primary = primary;
  const btn = $('ov-primary');
  if (btn) {
    btn.textContent = primary.label;
    btn.disabled = false;
  }
  setText('ov-primary-hint', primary.hint);
}

async function runPrimaryAction() {
  const action = state.primary.action;
  if (action === 'settings') switchScreen('settings');
  else if (action === 'refresh') await refreshStatus();
  else if (action === 'open') await doOpenEpoch();
  else if (action === 'submit') switchScreen('submit');
  else if (action === 'close') requestClose();
  else if (action === 'export') await exportEvidence();
}

/* ------------------------------------------------------------------ */
/* epoch screen + close flow                                           */
/* ------------------------------------------------------------------ */

function renderEpochScreen() {
  const st = state.status;
  const label = ordererLabel();
  setText('ep-epoch', st ? String(st.epoch) : '—');
  setBadge('ep-state-badge', label, label === 'OPEN' ? 'live' : label === 'SEALING' ? 'warn' : label === 'READY' || label === 'CLOSED' ? 'ok' : 'muted');
  setText('ep-prev-close', st ? shortHex(st.previous_close_hash, 24) : '—');
  setText('ep-beacon', st ? shortHex(st.beacon_commitment, 24) : '—');
  setText('ep-validity', st ? shortHex(st.validity_rule_hash, 24) : '—');
  setText('ep-ordering', st ? shortHex(st.ordering_rule_hash, 24) : '—');
  setText('ep-count', st ? `${st.accepted_count} / ${MAX_INTENTS_PER_EPOCH}` : '—');
  setText('ep-root', st ? shortHex(st.transcript_root, 32) : '—');
  setText('ep-last-seq', st ? String(st.next_sequence) : '—');
  setText('ep-close-stage', state.closeStage);

  const openSig = $('ep-open-sig');
  if (openSig) {
    openSig.textContent = state.currentOpen
      ? `loaded · epoch ${state.currentOpen.body ? state.currentOpen.body.epoch : '—'} · signature ${state.currentOpen.signature ? 'signed' : 'missing'}`
      : 'NOT LOADED';
  }

  const warn = $('ep-warning');
  if (warn) {
    let text = '';
    if (label === 'SEALING') {
      text = 'SEALING — WAITING FOR DEVICE. Do not close again; the device is finishing the seal. No animated pre-close is shown.';
    } else if (label === 'SAFE READ-ONLY') {
      text = 'SAFE READ-ONLY. The device refused a mutation to protect evidence. Export the epoch and inspect diagnostics before power-cycling.';
    } else if (state.readOnly) {
      text = 'READ-ONLY bridge mode is configured (glassctl --read-only). Open, submit, and close are refused by the bridge as well as disabled here.';
    }
    warn.textContent = text;
    warn.classList.toggle('hidden', !text);
  }

  const msg = $('epoch-state-msg');
  if (msg && st) {
    msg.dataset.state = 'ok';
    msg.textContent = `Orderer ${label} · epoch ${st.epoch} · ${st.accepted_count} accepted · ${st.remaining_intent_capacity} intents left.`;
  }

  updateMutability();
  updatePrimaryAction();
}

function requestClose() {
  const st = state.status;
  if (!st) {
    pushEvent('EPOCH', 'REFUSED', 'No status loaded; refusing to close.');
    return;
  }
  const panel = $('close-confirm');
  setText(
    'close-confirm-text',
    `Close epoch ${st.epoch} with ${st.accepted_count} accepted intent(s)? The device will reveal the beacon and seal the ordered list.`,
  );
  if (panel) {
    panel.classList.remove('hidden');
    const btn = $('btn-close-confirm');
    if (btn) btn.focus();
  }
}

function cancelClose() {
  const panel = $('close-confirm');
  if (panel) panel.classList.add('hidden');
  const btn = $('btn-close-epoch');
  if (btn) btn.focus();
}

// Close shows only real stages. There is deliberately no timed pre-close frame
// animation: the text stays at SEALING until the device answers.
async function doCloseEpoch() {
  const panel = $('close-confirm');
  if (panel) panel.classList.add('hidden');

  if (state.mode === 'SIMULATION') {
    setCloseStage('SEALING — WAITING FOR DEVICE (SIMULATION)');
    const sim = await ensureSim();
    const out = await sim.closeEpoch();
    state.currentBundle = out.bundle;
    const close = out.close;
    setCloseStage(`SEALED — beacon ${shortHex(close.body.beacon, 20)} · ordered_list_hash ${shortHex(close.body.ordered_list_hash, 16)}`);
    const queue = $('demo-queue');
    if (queue) {
      queue.replaceChildren(
        ...out.bundle._metaAccepted.map((row) =>
          renderTicketRow(row.sequence, row.user, row.message, row.tx_id, row.final_position),
        ),
      );
    }
    addRowsFromBundle(out.bundle);
    renderReceipts();
    pushEvent('EPOCH', 'CLOSED', `simulation epoch ${close.body.epoch}: ${close.body.accepted_count} intents`);
    await applySimStatus();
    await runMalloryAction('honest');
    return;
  }

  setCloseStage('SEALING — WAITING FOR DEVICE');
  pushEvent('EPOCH', 'SEALING', 'Close request sent; waiting for the device response');
  updateMutability();

  const res = await apiFetch('/api/epoch/close', { method: 'POST', body: '{}', timeoutMs: 30000 });
  if (!res.ok) {
    if (res.kind === 'timeout') {
      setCloseStage('OUTCOME UNKNOWN — SEALING MAY HAVE COMPLETED; REFRESH STATUS');
      pushEvent('EPOCH', 'OUTCOME UNKNOWN', 'Close timed out; no automatic retry.');
    } else {
      setCloseStage(`CLOSE FAILED — ${res.error}`);
      pushEvent('EPOCH', 'FAILED', res.error);
    }
    throw new BridgeError(res.error || 'close failed', res);
  }

  const close = res.data && res.data.close ? res.data.close : null;
  if (!close) {
    setCloseStage('CLOSE RESPONSE MISSING — REFRESH STATUS');
    pushEvent('EPOCH', 'ERROR', 'Close response had no close statement.');
    return;
  }
  setCloseStage(
    `SEALED — beacon ${shortHex(close.body.beacon, 20)} · ordered_list_hash ${shortHex(close.body.ordered_list_hash, 16)}`,
  );
  pushEvent('EPOCH', 'CLOSED', `epoch ${close.body.epoch}: ${close.body.accepted_count} intents sealed`);
  try {
    await exportEpoch(close.body.epoch);
  } catch (err) {
    pushEvent('EPOCH', 'EXPORT ERROR', err.message || String(err));
  }
  await refreshStatus({ silent: true });
}

function setCloseStage(text) {
  state.closeStage = String(text);
  setText('ep-close-stage', state.closeStage);
  const demo = $('demo-close-status');
  if (demo) demo.textContent = `Close stage: ${state.closeStage}`;
  if (state.mode !== 'SIMULATION') {
    const msg = $('epoch-state-msg');
    if (msg && /^SEALING/.test(state.closeStage)) {
      msg.dataset.state = 'loading';
      msg.textContent = state.closeStage;
    }
  }
}

/* ------------------------------------------------------------------ */
/* mutability                                                          */
/* ------------------------------------------------------------------ */

function ordererIsOpen() {
  return Boolean(state.status && state.status.state === 'Open');
}

function updateMutability() {
  const locked = state.locked;
  const connected = state.mode !== 'DISCONNECTED';
  const open = ordererIsOpen();
  const accepted = state.status ? Number(state.status.accepted_count) : 0;
  const hasBundle = Boolean(state.currentBundle);

  const set = (id, disabled) => {
    const el = $(id);
    if (el) el.disabled = Boolean(disabled);
  };

  set('btn-open-epoch', locked || !connected || open || (state.status && state.status.state === 'Sealing'));
  set('btn-close-epoch', locked || !connected || !open || accepted === 0);
  set('btn-close-confirm', locked);
  set('btn-submit-intent', locked || !connected || !open || messageBytes() > MAX_MESSAGE_BYTES);
  set('btn-export-epoch', !connected && !hasBundle);
  set('btn-diag-probe', locked || state.mode !== 'REAL BOARD');
  set('ov-primary', false);
  set('atk-honest', !hasBundle);
  set('atk-omit', !hasBundle || accepted < 2);
  set('atk-inject', !hasBundle);
  set('atk-reorder', !hasBundle || accepted < 2);
  set('btn-download-bundle', !hasBundle);
  set('btn-slash-bond', locked || !hasBundle || !(state.lastCaughtCode === 'OMISSION' || state.lastCaughtCode === 'REORDERING'));
  set('btn-export-header', false);
}

/* ------------------------------------------------------------------ */
/* intents                                                             */
/* ------------------------------------------------------------------ */

function setSubmitStage(stage, failed = false) {
  state.submitStage = stage;
  const list = $('si-stages');
  if (!list) return;
  const items = Array.from(list.querySelectorAll('li'));
  let reached = false;
  for (const item of items) {
    const name = item.getAttribute('data-stage');
    item.classList.remove('stage-current', 'stage-done', 'stage-failed');
    if (failed && name === stage) {
      item.classList.add('stage-failed');
      reached = true;
    } else if (name === stage && !failed) {
      item.classList.add('stage-current');
      reached = true;
    } else if (!reached) {
      item.classList.add('stage-done');
    }
  }
}

function messageBytes() {
  const el = $('si-message');
  return new TextEncoder().encode(el ? el.value : '').length;
}

function updateByteCounter() {
  const n = messageBytes();
  setText('si-bytes', `${n} / ${MAX_MESSAGE_BYTES} bytes`);
  const warn = $('si-bytes-warn');
  if (warn) warn.classList.toggle('hidden', n <= MAX_MESSAGE_BYTES);
  const submit = $('btn-submit-intent');
  if (submit && n > MAX_MESSAGE_BYTES) submit.disabled = true;
  return n;
}

function validateIntent() {
  const n = updateByteCounter();
  if (n === 0) return { ok: false, message: 'Intent message is empty.' };
  if (n > MAX_MESSAGE_BYTES) return { ok: false, message: `Intent is ${n} bytes; the limit is ${MAX_MESSAGE_BYTES}.` };
  if (state.mode === 'DISCONNECTED') return { ok: false, message: 'No target: connect a board or use Demo Lab (simulation).' };
  if (!ordererIsOpen()) return { ok: false, message: `Target epoch is not open (orderer is ${ordererLabel()}).` };
  return { ok: true, message: `Valid: ${n} bytes, target epoch ${state.status ? state.status.epoch : '—'}.` };
}

async function doSubmitIntent() {
  const check = validateIntent();
  const errEl = $('si-stage-error');
  const unknown = $('si-outcome-unknown');
  if (unknown) unknown.classList.add('hidden');
  if (!check.ok) {
    if (errEl) {
      errEl.textContent = check.message;
      errEl.classList.remove('hidden');
    }
    return;
  }
  if (errEl) errEl.classList.add('hidden');

  const user = $('si-sender') ? $('si-sender').value : 'alice';
  const message = $('si-message') ? $('si-message').value : '';
  const nonce = state.nextNonce++;

  setSubmitStage('VALIDATING LOCALLY');
  if (state.mode === 'SIMULATION') {
    setSubmitStage('ENCRYPTING CELL');
    setSubmitStage('SENDING TO BOARD');
    const sim = await ensureSim();
    const out = await sim.submitNote(user, message, nonce);
    setSubmitStage('WAITING FOR BOARD');
    setSubmitStage('ACCEPTED — RECEIPT AVAILABLE');
    const row = {
      epoch: out.stmt.body.epoch,
      sequence: out.stmt.body.sequence,
      txId: out.stmt.body.tx_id,
      acceptedAtMs: null,
      token: out.token,
      sigStatus: 'VERIFIED',
      finalPosition: null,
      completeness: 'COMPLETE',
    };
    state.receiptRows.unshift(row);
    state.latestToken = out.token;
    state.latestReceipt = out.stmt;
    renderSubmissionResult(row, out.stmt);
    const queue = $('demo-queue');
    if (queue) queue.appendChild(renderTicketRow(row.sequence, user, message, row.txId));
    renderReceipts();
    pushEvent('INTENT', 'ACCEPTED', `simulation seq ${row.sequence} (${user})`);
    await applySimStatus();
    return;
  }

  setSubmitStage('ENCRYPTING CELL');
  setSubmitStage('SENDING TO BOARD');
  setSubmitStage('WAITING FOR BOARD');
  const res = await apiFetch('/api/intent/send', {
    method: 'POST',
    body: JSON.stringify({ user, message, nonce }),
    timeoutMs: 20000,
  });
  if (!res.ok) {
    if (res.kind === 'timeout') {
      setSubmitStage('WAITING FOR BOARD', true);
      if (unknown) unknown.classList.remove('hidden');
      pushEvent('INTENT', 'OUTCOME UNKNOWN', 'Submit timed out; look up the receipt before retrying.');
    } else {
      setSubmitStage('WAITING FOR BOARD', true);
      if (errEl) {
        errEl.textContent = res.error;
        errEl.classList.remove('hidden');
      }
      pushEvent('INTENT', 'FAILED', res.error);
    }
    throw new BridgeError(res.error || 'intent failed', res);
  }

  const receipt = res.data && res.data.receipt ? res.data.receipt : null;
  const token = res.data && res.data.token ? res.data.token : '';
  setSubmitStage('ACCEPTED — RECEIPT AVAILABLE');
  const row = {
    epoch: receipt ? receipt.body.epoch : state.status ? state.status.epoch : 0,
    sequence: receipt ? receipt.body.sequence : 0,
    txId: receipt ? receipt.body.tx_id : '',
    acceptedAtMs: null,
    token,
    sigStatus: 'VERIFIED',
    finalPosition: null,
    completeness: 'COMPLETE',
  };
  state.latestToken = token;
  state.latestReceipt = receipt;
  if (receipt) {
    state.receiptRows.unshift(row);
    renderSubmissionResult(row, receipt);
    const queue = $('demo-queue');
    if (queue) queue.appendChild(renderTicketRow(row.sequence, user, '(encrypted plaintext sealed)', row.txId));
    pushEvent('INTENT', 'ACCEPTED', `seq ${row.sequence} (${user}) · tx ${shortHex(row.txId, 10)}`);
  }
  renderReceipts();
  if ($('chk-blackhole-usb') && $('chk-blackhole-usb').checked) {
    const qr = $('qr-card');
    if (qr) qr.classList.add('hidden');
    pushEvent('INTENT', 'BLACKHOLED USB', 'Receipt hidden from host view; recover the GO1C locator from the OLED.');
  }
  await refreshStatus({ silent: true });
}

function renderSubmissionResult(row, stmt) {
  const panel = $('si-result');
  if (panel) panel.classList.remove('hidden');
  setText('si-seq', row.sequence);
  setText('si-epoch', row.epoch);
  setText('si-txid', shortHex(row.txId, 20));
  setText('si-sig', stmt && stmt.signature ? 'SIGNED (Ed25519)' : 'MISSING');
  const root = stmt && stmt.body ? stmt.body.transcript_root : '';
  setText('si-root', shortHex(root, 20));
  const raw = $('si-receipt-raw');
  if (raw) {
    raw.textContent = stmt ? JSON.stringify(stmt, null, 2) : '';
    raw.classList.add('hidden');
  }
  const link = $('latest-ticket-link');
  if (link && row.token) {
    link.href = `../verifier/js/receipt.html#GO1.${row.token.replace(/^GO1\./, '')}`;
    link.classList.remove('hidden');
  }
  renderReceiptQr(row.token).catch(() => {});
}

/* ------------------------------------------------------------------ */
/* receipts                                                            */
/* ------------------------------------------------------------------ */

// #region ticket-row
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
  txDiv.className = 'ticket-tx';
  txDiv.textContent = `tx ${String(txId).slice(0, 14)}...`;
  left.appendChild(txDiv);

  const stamp = document.createElement('span');
  stamp.className = 'wax-stamp';
  stamp.textContent = 'SEALED';
  row.appendChild(left);
  row.appendChild(stamp);
  return row;
}
// #endregion ticket-row

function addRowsFromBundle(bundle) {
  if (!bundle) return;
  const epoch = bundle.close && bundle.close.body ? bundle.close.body.epoch : 0;
  const receipts = Array.isArray(bundle.receipts) ? bundle.receipts : [];
  const bySeq = new Map();
  for (const entry of receipts) {
    const stmt = Array.isArray(entry) ? entry[1] : entry;
    if (stmt && stmt.body) bySeq.set(stmt.body.sequence, stmt);
  }
  const spk = bundle.device_public_key ? bundle.device_public_key.signing_public_key : '';
  const epk = bundle.device_public_key ? bundle.device_public_key.encryption_public_key : '';
  for (const row of bundle.accepted || []) {
    const stmt = bySeq.get(row.sequence);
    let token = '';
    if (stmt && spk && epk) {
      try {
        token = encodeReceiptTokenB64Url(stmt, spk, epk);
      } catch {
        token = '';
      }
    }
    const key = `${epoch}:${row.sequence}`;
    const next = {
      epoch: Number(row.epoch || epoch),
      sequence: Number(row.sequence),
      txId: row.tx_id,
      acceptedAtMs: null,
      token,
      sigStatus: stmt ? 'VERIFIED' : 'NOT CHECKED',
      finalPosition: row.final_position === undefined ? null : row.final_position,
      completeness: token ? 'COMPLETE' : 'INCOMPLETE',
      key,
    };
    const existing = state.receiptRows.findIndex((r) => `${r.epoch}:${r.sequence}` === key);
    if (existing >= 0) state.receiptRows[existing] = next;
    else state.receiptRows.push(next);
  }
}

function filteredReceiptRows() {
  const epochFilter = ($('rc-filter-epoch') || {}).value ? String($('rc-filter-epoch').value).trim() : '';
  const seqFilter = ($('rc-filter-seq') || {}).value ? String($('rc-filter-seq').value).trim() : '';
  const txFilter = ($('rc-filter-txid') || {}).value ? String($('rc-filter-txid').value).trim().toLowerCase() : '';
  const statusFilter = ($('rc-filter-status') || {}).value || 'any';
  return state.receiptRows.filter((row) => {
    if (epochFilter && String(row.epoch) !== epochFilter) return false;
    if (seqFilter && String(row.sequence) !== seqFilter) return false;
    if (txFilter && !String(row.txId || '').toLowerCase().startsWith(txFilter)) return false;
    if (statusFilter === 'receipt' && !row.token) return false;
    if (statusFilter === 'locator' && row.token) return false;
    if (statusFilter === 'missing' && row.completeness === 'COMPLETE') return false;
    return true;
  });
}

function receiptTableRow(row) {
  const tr = document.createElement('tr');
  const key = `${row.epoch}:${row.sequence}`;
  tr.tabIndex = 0;
  tr.dataset.key = key;
  if (state.selectedReceiptKey === key) tr.classList.add('is-selected');
  const activate = () => selectReceiptRow(row);
  tr.addEventListener('click', activate);
  tr.addEventListener('keydown', (ev) => {
    if (ev.key === 'Enter' || ev.key === ' ') {
      ev.preventDefault();
      activate();
    }
  });

  tr.appendChild(makeEl('td', 'mono-cell', String(row.sequence)));
  tr.appendChild(makeEl('td', 'mono-cell', String(row.epoch)));
  tr.appendChild(makeEl('td', 'mono-cell', shortHex(row.txId, 16)));
  tr.appendChild(makeEl('td', '', row.acceptedAtMs === null ? 'not reported' : String(row.acceptedAtMs)));

  const receiptCell = makeEl('td', 'col-optional');
  receiptCell.appendChild(makeEl('span', `badge ${row.token ? 'ok' : 'muted'}`, row.token ? 'YES' : 'LOCATOR ONLY'));
  tr.appendChild(receiptCell);

  const sigCell = makeEl('td', 'col-optional');
  sigCell.appendChild(makeEl('span', `badge ${row.sigStatus === 'VERIFIED' ? 'ok' : 'muted'}`, row.sigStatus));
  tr.appendChild(sigCell);

  const pos = makeEl('td', 'col-optional', row.finalPosition === null || row.finalPosition === undefined ? '—' : String(row.finalPosition));
  tr.appendChild(pos);

  const completeCell = makeEl('td');
  completeCell.appendChild(
    makeEl(
      'span',
      `badge ${row.completeness === 'COMPLETE' ? 'ok' : row.completeness === 'INCOMPLETE' ? 'warn' : 'muted'}`,
      row.completeness,
    ),
  );
  tr.appendChild(completeCell);
  return tr;
}

function renderReceipts() {
  const body = $('rc-table-body');
  const empty = $('rc-empty');
  if (!body) return;
  const rows = filteredReceiptRows();
  body.replaceChildren(...rows.map(receiptTableRow));
  if (empty) {
    empty.classList.toggle('hidden', rows.length > 0);
    empty.textContent = state.receiptRows.length === 0
      ? 'No receipts in this session. Submit an intent, or export a closed epoch from the Epoch screen.'
      : 'No receipts match the current filters.';
  }
}

function selectReceiptRow(row) {
  state.selectedReceiptKey = `${row.epoch}:${row.sequence}`;
  const panel = $('rc-detail');
  if (panel) panel.classList.remove('hidden');
  setText('rc-detail-title', `Receipt ${row.epoch}:${row.sequence}`);
  setBadge('rc-detail-badge', row.token ? 'FULL RECEIPT LOADED' : 'LOCATOR ONLY', row.token ? 'ok' : 'warn');
  setText('rc-d-seq', row.sequence);
  setText('rc-d-epoch', row.epoch);
  setText('rc-d-txid', row.txId);
  setText('rc-d-device', state.deviceId);
  const locatorNote = $('rc-locator-note');
  if (locatorNote) locatorNote.classList.toggle('hidden', Boolean(row.token));

  const bundle = state.currentBundle;
  const stmt = state.latestReceipt && state.latestReceipt.body && state.latestReceipt.body.sequence === row.sequence
    ? state.latestReceipt
    : null;
  setText('rc-d-root', stmt && stmt.body ? shortHex(stmt.body.transcript_root, 32) : bundle && bundle.close ? shortHex(bundle.close.body.final_transcript_root, 32) : '—');
  setText('rc-d-cell', stmt && stmt.body ? shortHex(stmt.body.cell_hash, 24) : '—');
  setText('rc-d-rule', stmt && stmt.body ? shortHex(stmt.body.ordering_rule_hash, 24) : bundle && bundle.close ? shortHex(bundle.close.body.ordering_rule_hash, 24) : '—');
  setText('rc-d-counter', stmt && stmt.body ? `${stmt.body.counter_mode} · ${stmt.body.counter_value}` : '—');
  renderReceipts();
}

/* ------------------------------------------------------------------ */
/* QR + evidence export                                                */
/* ------------------------------------------------------------------ */

async function renderReceiptQr(token) {
  const card = $('qr-card');
  const canvas = $('receipt-qr-canvas');
  const cap = $('qr-caption');
  if (!card || !canvas || !token) return;
  card.classList.remove('hidden');
  const cleanTok = `GO1.${token.replace(/^GO1\./, '')}`;
  const verifyUrl = `${window.location.origin}/verifier/js/receipt.html#${cleanTok}`;
  const res = await apiFetch('/api/qr', {
    method: 'POST',
    body: JSON.stringify({ data: verifyUrl }),
    timeoutMs: 8000,
  });
  if (!res.ok) {
    if (cap) cap.textContent = 'QR image requires glassctl serve (/api/qr); use the GO1 token or receipt.html instead.';
    return;
  }
  const qr = res.data;
  const w = qr.width;
  const quiet = 4;
  const scale = Math.max(2, Math.floor(180 / (w + quiet * 2)));
  const px = (w + quiet * 2) * scale;
  canvas.width = px;
  canvas.height = px;
  const ctx = canvas.getContext('2d');
  ctx.fillStyle = '#ffffff';
  ctx.fillRect(0, 0, px, px);
  ctx.fillStyle = '#171717';
  for (let y = 0; y < w; y++) {
    const qrRow = qr.rows[y] || '';
    for (let x = 0; x < w; x++) {
      if (qrRow[x] === '1') ctx.fillRect((x + quiet) * scale, (y + quiet) * scale, scale, scale);
    }
  }
  if (cap) cap.textContent = `Scan with a phone or receipt.html (${w}x${w} QR) — verifies Ed25519 plus a pinned device_id offline.`;
}

function downloadJson(filename, obj) {
  const blob = new Blob([JSON.stringify(obj, null, 2)], { type: 'application/json' });
  const a = document.createElement('a');
  a.href = URL.createObjectURL(blob);
  a.download = filename;
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 2000);
}

async function exportEpoch(epoch) {
  const ep = Number(
    epoch !== undefined && epoch !== null
      ? epoch
      : state.status ? state.status.epoch : state.currentBundle && state.currentBundle.close ? state.currentBundle.close.body.epoch : 0,
  );
  if (!ep) throw new BridgeError('No epoch available to export yet.', { kind: 'local' });
  const exp = await apiJson(`/api/epoch/export?epoch=${encodeURIComponent(ep)}`, { timeoutMs: 20000 });
  state.currentBundle = {
    device_public_key: exp.device_public_key,
    epoch_open: exp.epoch_open,
    accepted: exp.accepted,
    receipts: exp.receipts,
    close: exp.close,
  };
  addRowsFromBundle(state.currentBundle);
  renderReceipts();
  pushEvent('EPOCH', 'EXPORTED', `epoch ${ep}: ${(exp.accepted || []).length} accepted intents`);
  return state.currentBundle;
}

async function exportEvidence() {
  try {
    if (!state.currentBundle && state.bridgeConnected) await exportEpoch();
    if (!state.currentBundle) {
      pushEvent('EXPORT', 'EMPTY', 'No bundle loaded; nothing to export.');
      return;
    }
    const epoch = state.currentBundle.close && state.currentBundle.close.body ? state.currentBundle.close.body.epoch : 'current';
    downloadJson(`glass-order-epoch-${epoch}.json`, state.currentBundle);
    pushEvent('EXPORT', 'DOWNLOADED', `bundle for epoch ${epoch}`);
  } catch (err) {
    pushEvent('EXPORT', 'FAILED', err.message || String(err));
  }
}

/* ------------------------------------------------------------------ */
/* pinning (manual, out-of-band, rejects mismatch)                     */
/* ------------------------------------------------------------------ */

// #region pin
function fingerprintMatches(expected, actual) {
  const norm = (v) => String(v || '').trim().toLowerCase().split(/\s+/).filter(Boolean).join(' ');
  const a = norm(expected);
  const b = norm(actual);
  if (!a || !b) return false;
  if (a === b) return true;
  const hexA = a.replace(/[^0-9a-f]/g, '');
  const hexB = b.replace(/[^0-9a-f]/g, '');
  if (hexA.length < 16 || hexB.length < 16) return false;
  return hexA === hexB || hexB.startsWith(hexA) || hexA.startsWith(hexB);
}

function evaluatePin(expected, actual, channel) {
  const trimmed = String(expected || '').trim();
  if (!trimmed) {
    return { ok: false, reason: 'MISSING', message: 'Enter the fingerprint you read from the board or an independent channel.' };
  }
  if (!actual) {
    return { ok: false, reason: 'NO_DEVICE', message: 'No device fingerprint from a live board yet. Connect the board and read status first.' };
  }
  if (!fingerprintMatches(trimmed, actual)) {
    return { ok: false, reason: 'MISMATCH', message: 'PIN REJECTED — the expected fingerprint does not match the device response.' };
  }
  const method = channel === 'none' ? 'TOFU' : 'MANUAL';
  return {
    ok: true,
    reason: 'MATCH',
    method,
    message: method === 'TOFU'
      ? 'Pinned as DEVELOPMENT / TOFU — no independent channel was used, so an impostor emulator cannot be detected.'
      : 'Pinned from an independent channel; mismatching devices are rejected.',
  };
}
// #endregion pin

function pinFingerprint(rawInput, channel) {
  const result = evaluatePin(rawInput, state.fingerprint, channel);
  if (!result.ok && result.reason === 'MISMATCH' && pinMatchesDevice(rawInput)) {
    result.ok = true;
    result.reason = 'MATCH';
    result.method = channel === 'none' ? 'TOFU' : 'MANUAL';
    result.message = result.method === 'TOFU'
      ? 'Pinned as DEVELOPMENT / TOFU — no independent channel was used, so an impostor emulator cannot be detected.'
      : 'Pinned from an independent channel; mismatching devices are rejected.';
  }
  const err = $('ve-pin-error');
  if (!result.ok) {
    state.pinError = result.message;
    if (err) {
      err.textContent = result.message;
      err.classList.remove('hidden');
    }
    pushEvent('PIN', result.reason, result.message);
    return result;
  }
  state.pinnedFp = String(rawInput).trim();
  state.pinMethod = result.method;
  state.pinError = '';
  if (err) err.classList.add('hidden');
  localStorage.setItem('glass_pinned_fp', state.pinnedFp);
  localStorage.setItem('glass_pin_method', state.pinMethod);
  renderPinState();
  pushEvent('PIN', result.method, result.message);
  return result;
}

function clearPin() {
  state.pinnedFp = '';
  state.pinMethod = '';
  state.pinError = '';
  localStorage.removeItem('glass_pinned_fp');
  localStorage.removeItem('glass_pin_method');
  const err = $('ve-pin-error');
  if (err) err.classList.add('hidden');
  renderPinState();
  pushEvent('PIN', 'CLEARED', 'Local fingerprint pin removed.');
}

/* ------------------------------------------------------------------ */
/* verification summary (pure: exercised by web/test_web.mjs)           */
/* ------------------------------------------------------------------ */

// #region verify-summary
function deriveVerificationSummary(input) {
  const opts = input || {};
  const kind = opts.kind || 'none';
  const vr = opts.vr || null;
  const lines = vr && Array.isArray(vr.lines) ? vr.lines : [];
  const text = lines.join('\n');
  const isLocator = kind === 'locator';
  const isBundle = kind === 'bundle';
  const complete = Boolean(opts.complete);

  const verifiedSig = !isLocator && /RECEIPT_AUTHENTIC:\s*YES/.test(text);
  const failedSig = !isLocator && (/RECEIPT_AUTHENTIC:\s*NO/.test(text) || Boolean(vr && vr.ok === false));
  const pinLine = (text.match(/PIN_STATUS:\s*(.+)/) || [])[1] || '';
  let identity = 'UNPINNED';
  if (/PIN_MISMATCH/.test(pinLine)) identity = 'MISMATCH';
  else if (/NOT PINNED|UNPINNED/i.test(pinLine)) identity = 'UNPINNED';
  else if (/matches loaded device_public_key/i.test(pinLine)) identity = 'BUNDLE KEY ONLY';
  else if (/PINNED/.test(pinLine)) identity = 'PINNED MATCH';

  let exec = 'NOT CHECKED';
  if (/omission:/i.test(text)) exec = 'OMISSION';
  else if (/injection:/i.test(text)) exec = 'INJECTION';
  else if (/reordering:/i.test(text)) exec = 'REORDER';
  else if (/PRESENT_IN_EXECUTION:\s*NO/.test(text)) exec = 'MISMATCH';
  else if (/PRESENT_IN_EXECUTION:\s*YES/.test(text)) exec = 'MATCH';

  const closeInvalid = /FAIL\s+close\.json/.test(text);
  const includedYes = /INCLUDED_IN_FINAL_CLOSE:\s*YES/.test(text);
  const includedNo = /INCLUDED_IN_FINAL_CLOSE:\s*NO/.test(text);

  const rows = [
    {
      key: 'format',
      result: isLocator ? 'VALID (locator format)' : vr ? (failedSig && /decode|missing device_public_key|UNSUPPORTED|INVALID/i.test(text) && !verifiedSig ? 'INVALID' : 'VALID') : 'NOT CHECKED',
    },
    { key: 'receipt', result: isLocator ? 'NO' : vr ? 'YES' : 'NO' },
    { key: 'signature', result: isLocator ? 'NOT CHECKED' : verifiedSig ? 'VERIFIED' : vr ? 'INVALID' : 'NOT CHECKED' },
    { key: 'identity', result: isLocator ? 'UNPINNED' : vr ? identity : 'NOT CHECKED' },
    { key: 'epoch', result: isBundle ? (vr ? (failedSig ? 'MISMATCH' : 'MATCH') : 'NOT CHECKED') : 'NOT CHECKED' },
    { key: 'chain', result: includedYes ? 'MATCH' : includedNo ? 'MISMATCH' : 'NOT CHECKED' },
    { key: 'close', result: isBundle ? (closeInvalid ? 'INVALID' : vr ? 'VERIFIED' : 'NOT CHECKED') : 'NOT CHECKED' },
    { key: 'orderhash', result: isBundle ? (vr && vr.ok ? 'MATCH' : vr ? 'MISMATCH' : 'NOT CHECKED') : 'NOT CHECKED' },
    { key: 'exec', result: isLocator ? 'NOT CHECKED' : exec },
    { key: 'witness', result: opts.witnessProvided ? 'MATCH' : 'NOT PROVIDED' },
    { key: 'complete', result: complete ? 'COMPLETE' : 'INCOMPLETE' },
  ];

  let overall = 'NOT CHECKED';
  if (isLocator) {
    overall = rows[0].result.startsWith('VALID')
      ? 'LOCATOR MATCHED — NOT A SIGNATURE VERIFICATION'
      : 'INVALID';
  } else if (!vr) {
    overall = 'NOT CHECKED';
  } else if (kind === 'token') {
    if (verifiedSig) overall = identity === 'PINNED MATCH' ? 'VERIFIED' : 'PARTIALLY VERIFIED';
    else overall = 'INVALID';
  } else if (vr.ok === true) {
    overall = verifiedSig && rows[6].result === 'VERIFIED' && rows[8].result === 'MATCH' && complete
      ? 'VERIFIED'
      : 'PARTIALLY VERIFIED';
  } else {
    overall = 'INVALID';
  }

  const toneOf = (result) => {
    if (/VERIFIED|MATCH$|^YES$|^COMPLETE$|^VALID/.test(result)) return 'ok';
    if (/INVALID|MISMATCH|MISSING|REJECT|OMISSION|INJECTION|REORDER/.test(result)) return 'bad';
    if (/LOCATOR|TOFU|PARTIAL/.test(result)) return 'warn';
    return 'muted';
  };

  return {
    overall,
    overallTone: overall === 'VERIFIED' ? 'ok' : overall === 'INVALID' ? 'bad' : overall === 'NOT CHECKED' ? 'muted' : 'warn',
    rows: rows.map((r) => ({ ...r, tone: toneOf(r.result) })),
  };
}

function overallToneFor(label) {
  if (label === 'VERIFIED') return 'ok';
  if (label === 'INVALID') return 'bad';
  if (label === 'NOT CHECKED') return 'muted';
  return 'warn';
}
// #endregion verify-summary

function applyVerification(summary, outputText) {
  const map = {
    format: 've-check-format',
    receipt: 've-check-receipt',
    signature: 've-check-signature',
    identity: 've-check-identity',
    epoch: 've-check-epoch',
    chain: 've-check-chain',
    close: 've-check-close',
    orderhash: 've-check-orderhash',
    exec: 've-check-exec',
    witness: 've-check-witness',
    complete: 've-check-complete',
  };
  for (const row of summary.rows) {
    const id = map[row.key];
    const el = $(id);
    if (!el) continue;
    el.replaceChildren(makeEl('span', `badge ${row.tone}`, row.result));
  }
  setBadge('ve-overall', summary.overall, overallToneFor(summary.overall));
  const out = $('ve-output');
  if (out) out.textContent = outputText;
  const st = $('ve-state');
  if (st) {
    st.dataset.state = summary.overall === 'INVALID' ? 'error' : 'ok';
    st.textContent = `Checked at ${localTimeStamp()} · ${summary.overall}`;
  }
}

function resetVerification() {
  const summary = deriveVerificationSummary({ kind: 'none', vr: null, complete: false });
  applyVerification(summary, 'Awaiting ticket or fixture...');
}

/* ------------------------------------------------------------------ */
/* fixtures, ledger, capability map                                    */
/* ------------------------------------------------------------------ */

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

function bundleIsComplete(map) {
  if (!map) return false;
  return Boolean(
    map['device_public_key.json'] &&
    map['epoch_open.json'] &&
    Array.isArray(map['accepted.json']) &&
    map['close.json'] &&
    map['executed_block.json'],
  );
}

// #region capability
function capabilityLabel(status, currentBuildMatch) {
  const s = String(status || '').toUpperCase();
  if (s.includes('BOARD-TESTED') || s.includes('BOARD TESTED')) {
    return currentBuildMatch ? 'VERIFIED ON CURRENT BUILD' : 'PREVIOUS BUILD TEST';
  }
  return 'NOT VERIFIED ON CURRENT BUILD';
}
// #endregion capability

async function initChipMap() {
  const grid = $('capability-grid');
  const badge = $('capability-state');
  if (!grid) return;

  let ledger = null;
  let report = null;
  try {
    const res = await fetch('../evidence/ledger.json', { cache: 'no-store' });
    if (res.ok) ledger = await res.json();
  } catch {
    ledger = null;
  }
  try {
    const res = await fetch('../evidence/build_report.json', { cache: 'no-store' });
    if (res.ok) report = await res.json();
  } catch {
    report = null;
  }

  const currentBuildMatch = Boolean(
    report && state.buildId && String(report.build_id || '').toLowerCase() === String(state.buildId).toLowerCase(),
  );
  state.capabilities = { loaded: Boolean(ledger), ledger, currentBuildMatch };
  if (badge) setBadge('capability-state', ledger ? (currentBuildMatch ? 'current build test report' : 'ledger only') : 'unavailable', ledger ? (currentBuildMatch ? 'ok' : 'warn') : 'bad');

  if (!ledger || !Array.isArray(ledger.silicon)) {
    grid.replaceChildren(
      makeEl('p', 'state-line', 'Capability data unavailable (evidence/ledger.json not reachable). No capability is claimed.'),
    );
    return;
  }

  const cards = ledger.silicon.map((entry) => {
    const card = makeEl('div', 'chip-card');
    const head = makeEl('div', 'chip-card-head');
    head.appendChild(makeEl('strong', 'chip-title', String(entry.block || 'unknown block')));
    const label = capabilityLabel(entry.status, currentBuildMatch);
    head.appendChild(makeEl('span', `badge ${label === 'VERIFIED ON CURRENT BUILD' ? 'ok' : label === 'PREVIOUS BUILD TEST' ? 'warn' : 'muted'}`, label));
    card.appendChild(head);
    card.appendChild(makeEl('div', 'chip-desc', `${entry.status || 'unknown'} · ledger ${entry.ledger_id || 'NONE'}`));
    card.appendChild(makeEl('div', 'chip-desc', String(entry.reason || '')));
    return card;
  });
  grid.replaceChildren(...cards);
}

/* ------------------------------------------------------------------ */
/* ledger rendering (kept DOM-safe; exercised by tests)                */
/* ------------------------------------------------------------------ */

function renderLedgerRow(col1, col2, col3) {
  const row = document.createElement('div');
  row.className = 'ledger-row';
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
      'PLATFORM_POSTURE: DEVELOPER MODE — anyone with USB access can replace this firmware (self-reported; a reflashed device can omit or lie)';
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
      claimsHost.replaceChildren(...(ledger.entries || []).map((e) => renderLedgerRow(e.id, e.label, e.claim)));
    }
    if (chipHost) {
      chipHost.replaceChildren(...(ledger.silicon || []).map((s) => renderLedgerRow(s.block, s.status, s.reason)));
    }
    if (limitsHost) {
      limitsHost.replaceChildren(...(ledger.limits || []).map((l) => renderLedgerRow(l.id, l.label, `${l.title}: ${l.detail}`)));
    }
  } catch (err) {
    if (claimsHost) {
      claimsHost.textContent = `Ledger unavailable over current origin (${(err && err.message) || err}); open via local HTTP server.`;
    }
  }
}

/* ------------------------------------------------------------------ */
/* diagnostics                                                         */
/* ------------------------------------------------------------------ */

function renderDiagnostics() {
  const st = state.status;
  setText('dg-fingerprint', state.fingerprint);
  setText('dg-identity', state.deviceId);
  setText('dg-firmware', state.buildId ? `${shortHex(state.buildId, 16)} · SELF-REPORTED` : '—');
  const posture = st && /^0+$/.test(String(st.boot_report_hash || ''))
    ? 'UNMEASURED (all-zero boot_report_hash; no runtime measurement registers)'
    : st ? shortHex(st.boot_report_hash, 24) : '—';
  setText('dg-posture', posture);
  setText(
    'dg-rollback',
    st ? (st.rollback_detected ? 'DETECTED — device reports a rollback; treat this evidence as suspect' : 'not detected (device-reported)') : '—',
  );
  setText('dg-provisioned', st ? (st.provisioned ? 'yes' : 'NO — device is unprovisioned') : '—');
  setText('dg-owc', st ? `${st.counter_mode} · value ${st.counter_value} · read-only here` : '—');
  setText('dg-rram', st ? `epoch ${st.epoch} · ${st.accepted_count} accepted · ${st.remaining_intent_capacity} intent capacity left · ${CLOSE_RESERVE_SLOTS} reserved close slots` : '—');
  setText('dg-pids', state.mode === 'REAL BOARD' ? 'ordererd PID 8 (hostlink), BIO cores reported by probe only' : 'NO TELEMETRY');
  const ks = $('dg-keystore');
  if (ks && !state.lastProbe) ks.textContent = 'NOT PROBED — run the isolation probe (never prints key bytes)';
  renderPinState();
}

/* ------------------------------------------------------------------ */
/* adversarial demo helpers                                            */
/* ------------------------------------------------------------------ */

async function runMalloryAction(kind) {
  if (kind === 'rewind') {
    const files = await fetchBundleFromRepo('evidence/rollback');
    const vr = await verifyBundle(files, { witnessCounter: 99 });
    showGotcha('ROLLBACK', vr, 'Checked the signed SafeReadOnly rollback fixture plus an ahead witness counter.');
    return;
  }
  if (kind === 'withhold') {
    const files = await fetchBundleFromRepo('evidence/prev_close_missing');
    const vr = await verifyBundle(files);
    showGotcha('PREV_CLOSE_MISSING', vr, 'Epoch 2 opened over Epoch 1 while Close 1 was absent (unattributable without independent custody).');
    return;
  }
  if (!state.currentBundle) return;
  const ordered = state.currentBundle.accepted.map((a) => a.tx_id);

  if (kind === 'wrong_device') {
    const map = makeFilesMapFromBundle(state.currentBundle, ordered);
    const vr = await verifyBundle(map, { expectDeviceId: 'ff'.repeat(32) });
    showGotcha('DEVICE_NOT_ENROLLED', vr, 'The pinned expected device_id did not match this box.');
    return;
  }

  let execIds = [...ordered];
  let forcedCode = null;
  if (kind === 'omit') {
    const target = state.currentBundle.accepted.find((r) => r.sequence === 2) || state.currentBundle.accepted[0];
    execIds = ordered.filter((id) => id !== target.tx_id);
    forcedCode = 'OMISSION';
  } else if (kind === 'inject') {
    execIds.push('ee'.repeat(32));
    forcedCode = 'INJECTION';
  } else if (kind === 'reorder') {
    if (execIds.length >= 2) [execIds[0], execIds[1]] = [execIds[1], execIds[0]];
    forcedCode = 'REORDERING';
  }
  const map = makeFilesMapFromBundle(state.currentBundle, execIds);
  const vr = await verifyBundle(map, {
    expectDeviceId: state.deviceId || state.currentBundle.device_public_key.device_id,
  });
  const code = detectVerdictCode(vr, vr.ok ? null : forcedCode);
  showGotcha(code, vr);
}

function makeFilesMapFromBundle(bundle, executedTxIds) {
  return {
    'device_public_key.json': structuredClone(bundle.device_public_key),
    'epoch_open.json': structuredClone(bundle.epoch_open),
    'accepted.json': structuredClone(bundle.accepted),
    'close.json': structuredClone(bundle.close),
    'executed_block.json': { executed_tx_ids: executedTxIds },
    receipts: bundle.receipts || [],
  };
}

let verdicts = {};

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
  if (card) {
    card.classList.remove('hidden', 'pass', 'fail');
    card.classList.add(info.badge === 'pass' ? 'pass' : 'fail');
  }
  setBadge('gotcha-code', `${code} (${state.mode})`, info.badge === 'pass' ? 'ok' : 'bad');
  setText('gotcha-title', info.title);
  setText('gotcha-headline', info.headline);
  setText('gotcha-plain', note ? `${info.plain} ${note}` : info.plain);

  const pUl = $('gotcha-proves');
  if (pUl) pUl.replaceChildren(...(info.proves || []).map((p) => makeEl('li', '', p)));
  const lUl = $('gotcha-limits');
  if (lUl) lUl.replaceChildren(...(info.doesNotProve || []).map((l) => makeEl('li', '', l)));
  setText('gotcha-raw', (verifyRes && verifyRes.lines ? verifyRes.lines : []).join('\n'));

  state.lastCaughtCode = code;
  updateSlashButton(code);
  updateMutability();
}

function updateSlashButton(code) {
  const btn = $('btn-slash-bond');
  const status = $('slash-status');
  if (!btn) return;
  const relevant = code === 'OMISSION' || code === 'REORDERING';
  btn.disabled = state.locked || !relevant || !state.currentBundle;
  if (!status) return;
  if (!relevant) status.textContent = '';
  else if (code === 'REORDERING') status.textContent = 'Ready: slashForReorder needs an anchored epoch and executed batch on-chain.';
  else status.textContent = 'GlassLog.sol has no omission slash; this stakes a sequencer bond instead.';
}

/* ------------------------------------------------------------------ */
/* demo lab + guided walkthrough                                       */
/* ------------------------------------------------------------------ */

function renderDemoPanel() {
  const sim = state.sim;
  setText('demo-state', sim.state || 'Idle');
  setText('demo-epoch', String(sim.epoch || 0));
  setText('demo-count', String((sim.accepted || []).length));
  setText('demo-budget', String(sim.capacityBudget));
  const returnRow = $('demo-return-row');
  if (returnRow) returnRow.classList.toggle('hidden', !state.bridgeConnected);
}

async function demoOpen() {
  await ensureSim();
  const open = await state.sim.openEpoch();
  state.currentOpen = open;
  state.currentBundle = null;
  setMode('SIMULATION');
  const queue = $('demo-queue');
  if (queue) queue.replaceChildren();
  setText('demo-close-status', 'Close stage: IDLE');
  state.closeStage = 'IDLE';
  renderDemoPanel();
  pushEvent('DEMO', 'OPEN', `simulated epoch ${open.body.epoch} opened`);
  await applySimStatus();
}

async function demoSend(user, message) {
  await ensureSim();
  const nonce = state.nextNonce++;
  const out = await state.sim.submitNote(user, message, nonce);
  setMode('SIMULATION');
  const queue = $('demo-queue');
  if (queue) queue.appendChild(renderTicketRow(out.stmt.body.sequence, user, message, out.stmt.body.tx_id));
  state.latestToken = out.token;
  state.latestReceipt = out.stmt;
  state.receiptRows.unshift({
    epoch: out.stmt.body.epoch,
    sequence: out.stmt.body.sequence,
    txId: out.stmt.body.tx_id,
    acceptedAtMs: null,
    token: out.token,
    sigStatus: 'VERIFIED',
    finalPosition: null,
    completeness: 'COMPLETE',
  });
  renderReceipts();
  renderDemoPanel();
  pushEvent('DEMO', 'ACCEPTED', `seq ${out.stmt.body.sequence} (${user})`);
  await applySimStatus();
}

async function demoFill() {
  if (state.sim.state !== 'Open') await demoOpen();
  await demoSend('alice', 'pay shopkeeper $5');
  await demoSend('bob', 'mint pass #42');
  await demoSend('carol', 'vote yes on #7');
}

async function demoClose() {
  if (state.sim.state !== 'Open') return;
  setCloseStage('SEALING — WAITING FOR DEVICE (SIMULATION)');
  const out = await state.sim.closeEpoch();
  state.currentBundle = out.bundle;
  setMode('SIMULATION');
  setCloseStage(`SEALED — beacon ${shortHex(out.close.body.beacon, 20)} · ordered_list_hash ${shortHex(out.close.body.ordered_list_hash, 16)}`);
  const queue = $('demo-queue');
  if (queue) {
    queue.replaceChildren(
      ...out.bundle._metaAccepted.map((row) => renderTicketRow(row.sequence, row.user, row.message, row.tx_id, row.final_position)),
    );
  }
  addRowsFromBundle(out.bundle);
  renderReceipts();
  renderDemoPanel();
  pushEvent('DEMO', 'CLOSED', `simulated epoch ${out.close.body.epoch} sealed`);
  await applySimStatus();
  await runMalloryAction('honest');
}

async function startGuidedWalkthrough() {
  switchScreen('demo');
  const setCap = (txt) => setText('guided-caption', txt);
  const reduceMotion = () =>
    document.body.classList.contains('reduced-motion') ||
    (typeof matchMedia === 'function' && matchMedia('(prefers-reduced-motion: reduce)').matches);
  const pause = (ms) => new Promise((resolve) => {
    judgeTimer = setTimeout(resolve, reduceMotion() ? 0 : ms);
  });
  try {
    await ensureSim();
    if (state.sim.state !== 'Open') await demoOpen();
    setCap('Step 1/4: simulated epoch open with a committed beacon.');
    await pause(400);
    setCap('Step 2/4: alice, bob, and carol submit sample intents and receive signed GO1 receipts.');
    await demoSend('alice', 'pay shopkeeper $5');
    await demoSend('bob', 'mint pass #42');
    await demoSend('carol', 'vote yes on #7');
    await pause(400);
    setCap('Step 3/4: close the simulated epoch and verify the honest copy.');
    await demoClose();
    await pause(400);
    setCap('Step 4/4: the verifier catches an omitted intent immediately.');
    await runMalloryAction('omit');
    setCap('Walkthrough complete. Try the other adversarial checks or Verify Evidence.');
  } catch (err) {
    setCap(`Walkthrough stopped: ${(err && err.message) || err}`);
  }
}

/* ------------------------------------------------------------------ */
/* settings                                                            */
/* ------------------------------------------------------------------ */

function initSettings() {
  const refresh = $('set-refresh');
  if (refresh) {
    refresh.value = String(state.refreshMs);
    refresh.addEventListener('change', () => {
      state.refreshMs = Number(refresh.value) || 0;
      localStorage.setItem('glass_refresh_ms', String(state.refreshMs));
      setPolling();
      renderOverview();
    });
  }
  const motion = $('set-motion');
  if (motion) {
    motion.checked = document.body.classList.contains('reduced-motion');
    motion.addEventListener('change', () => {
      document.body.classList.toggle('reduced-motion', motion.checked);
      localStorage.setItem('glass_reduced_motion', motion.checked ? '1' : '0');
    });
  }
  const lock = $('set-readonly');
  if (lock) {
    lock.addEventListener('change', () => {
      state.clientLock = lock.checked;
      applyReadOnly();
      pushEvent('SETTINGS', 'MUTATION LOCK', lock.checked ? 'Client-side mutations disabled' : 'Client-side mutations enabled');
    });
  }
  const target = $('set-target');
  if (target) {
    target.addEventListener('change', () => {
      pushEvent('SETTINGS', 'TARGET', `${target.value} recorded (bridge restart required to apply)`);
    });
  }
  $('btn-set-pin')?.addEventListener('click', () => {
    const channel = $('set-pin-channel') ? $('set-pin-channel').value : 'oled';
    const input = $('set-pin-input') ? $('set-pin-input').value : '';
    const result = pinFingerprint(input, channel);
    const err = $('set-pin-error');
    if (err) {
      err.textContent = result.ok ? '' : result.message;
      err.classList.toggle('hidden', result.ok);
    }
    if (result.ok && $('set-pin-input')) $('set-pin-input').value = '';
  });
  $('btn-set-pin-clear')?.addEventListener('click', clearPin);
}

/* ------------------------------------------------------------------ */
/* polling                                                             */
/* ------------------------------------------------------------------ */

function setPolling() {
  if (pollTimer) {
    clearInterval(pollTimer);
    pollTimer = null;
  }
  if (state.refreshMs > 0 && (state.mode === 'REAL BOARD' || state.mode === 'LOCAL EMULATOR')) {
    pollTimer = setInterval(() => {
      if (document.hidden) return;
      refreshStatus({ silent: true }).catch(() => {});
    }, state.refreshMs);
  }
}

function startAgeClock() {
  if (ageTimer) clearInterval(ageTimer);
  ageTimer = setInterval(() => {
    if (!state.lastSeenAt) return;
    const age = Date.now() - state.lastSeenAt;
    if (age > Math.max(3 * state.refreshMs, 15000) && state.link === 'CONNECTED') {
      state.link = 'STALE';
    }
    renderHeader();
    renderOverview();
  }, 1000);
}

/* ------------------------------------------------------------------ */
/* wiring                                                              */
/* ------------------------------------------------------------------ */

function bindActions() {
  $('btn-export-header')?.addEventListener('click', () => exportEvidence());
  $('btn-help')?.addEventListener('click', () => {
    const dlg = $('help-dialog');
    if (dlg && typeof dlg.showModal === 'function') dlg.showModal();
    else if (dlg) dlg.setAttribute('open', '');
  });
  $('btn-help-close')?.addEventListener('click', () => {
    const dlg = $('help-dialog');
    if (dlg && typeof dlg.close === 'function') dlg.close();
  });

  $('btn-clear-events')?.addEventListener('click', () => {
    state.events = [];
    state.eventSeq = 0;
    renderEvents();
    setText('ov-last-event', '—');
  });

  $('ov-primary')?.addEventListener('click', () => {
    runPrimaryAction().catch((err) => pushEvent('ACTION', 'FAILED', err.message || String(err)));
  });
  $('btn-refresh-status')?.addEventListener('click', () => {
    refreshStatus().catch((err) => pushEvent('STATUS', 'FAILED', err.message || String(err)));
  });
  $('btn-open-epoch')?.addEventListener('click', () => {
    doOpenEpoch().catch((err) => pushEvent('EPOCH', 'FAILED', err.message || String(err)));
  });
  $('btn-close-epoch')?.addEventListener('click', () => requestClose());
  $('btn-close-cancel')?.addEventListener('click', () => cancelClose());
  $('btn-close-confirm')?.addEventListener('click', () => {
    doCloseEpoch().catch((err) => pushEvent('EPOCH', 'FAILED', err.message || String(err)));
  });
  $('btn-export-epoch')?.addEventListener('click', () => {
    exportEpoch().catch((err) => pushEvent('EXPORT', 'FAILED', err.message || String(err)));
  });

  $('si-message')?.addEventListener('input', () => updateByteCounter());
  $('btn-validate-intent')?.addEventListener('click', () => {
    const check = validateIntent();
    const err = $('si-stage-error');
    if (err) {
      err.textContent = check.message;
      err.classList.toggle('hidden', check.ok);
    }
    pushEvent('INTENT', check.ok ? 'VALID' : 'REFUSED', check.message);
  });
  $('btn-submit-intent')?.addEventListener('click', () => {
    doSubmitIntent().catch((err) => {
      const el = $('si-stage-error');
      if (el) {
        el.textContent = err.message || String(err);
        el.classList.remove('hidden');
      }
    });
  });
  $('btn-copy-txid')?.addEventListener('click', async () => {
    if (!state.latestReceipt || !state.latestReceipt.body) return;
    try {
      await navigator.clipboard.writeText(state.latestReceipt.body.tx_id);
      pushEvent('INTENT', 'COPIED', 'TX ID copied to clipboard');
    } catch {
      pushEvent('INTENT', 'COPY FAILED', 'Clipboard unavailable; select the TX ID text manually.');
    }
  });
  $('btn-show-receipt')?.addEventListener('click', () => {
    const raw = $('si-receipt-raw');
    if (raw) raw.classList.toggle('hidden');
  });
  $('btn-verify-receipt')?.addEventListener('click', () => {
    if (!state.latestToken) {
      pushEvent('VERIFY', 'EMPTY', 'No receipt token loaded yet.');
      return;
    }
    switchScreen('verify');
    const el = $('ve-token');
    if (el) el.value = state.latestToken;
    runVerifyToken().catch(() => {});
  });
  $('btn-export-receipt')?.addEventListener('click', () => {
    if (!state.latestReceipt) return;
    downloadJson(`glass-order-receipt-${state.latestReceipt.body.sequence}.json`, state.latestReceipt);
    pushEvent('EXPORT', 'RECEIPT', `receipt ${state.latestReceipt.body.sequence} downloaded`);
  });

  $('btn-receipt-refresh')?.addEventListener('click', () => {
    renderReceipts();
    pushEvent('RECEIPTS', 'REFRESH', `${state.receiptRows.length} row(s) in session`);
  });
  for (const id of ['rc-filter-epoch', 'rc-filter-seq', 'rc-filter-txid', 'rc-filter-status']) {
    $(id)?.addEventListener('input', () => renderReceipts());
    $(id)?.addEventListener('change', () => renderReceipts());
  }
  $('btn-rc-close')?.addEventListener('click', () => {
    $('rc-detail')?.classList.add('hidden');
    state.selectedReceiptKey = '';
    renderReceipts();
  });
  $('btn-rc-verify')?.addEventListener('click', () => {
    const row = state.receiptRows.find((r) => `${r.epoch}:${r.sequence}` === state.selectedReceiptKey);
    if (!row || !row.token) {
      pushEvent('VERIFY', 'LOCATOR ONLY', 'No full receipt loaded for this row.');
      return;
    }
    switchScreen('verify');
    const el = $('ve-token');
    if (el) el.value = row.token;
    runVerifyToken().catch(() => {});
  });
  $('btn-rc-export')?.addEventListener('click', () => {
    const row = state.receiptRows.find((r) => `${r.epoch}:${r.sequence}` === state.selectedReceiptKey);
    if (!row) return;
    downloadJson(`glass-order-receipt-${row.epoch}-${row.sequence}.json`, row);
    pushEvent('EXPORT', 'RECEIPT', `receipt ${row.epoch}:${row.sequence} downloaded`);
  });

  $('btn-ve-pin')?.addEventListener('click', () => {
    const input = $('ve-expected-fp') ? $('ve-expected-fp').value : '';
    pinFingerprint(input, 'manual');
  });
  $('btn-ve-clear-pin')?.addEventListener('click', clearPin);
  $('btn-ve-verify')?.addEventListener('click', () => {
    runVerify().catch((err) => {
      const st = $('ve-state');
      if (st) {
        st.dataset.state = 'error';
        st.textContent = `Verification failed: ${err.message || err}`;
      }
    });
  });
  $('ve-verifier')?.addEventListener('change', () => {
    const sel = $('ve-verifier');
    const cli = $('ve-cli');
    if (!sel || !cli) return;
    if (sel.value === 'cli') {
      cli.textContent = 'python3 verifier/verify_bundle.py <bundle-dir>\n# or: glassctl verify <bundle-dir>\nRun this outside the browser; the in-browser result above is unchanged.';
      cli.classList.remove('hidden');
    } else {
      cli.classList.add('hidden');
    }
  });
  $('btn-ve-load-valid')?.addEventListener('click', () => loadFixture('evidence/valid'));
  $('btn-ve-load-omission')?.addEventListener('click', () => loadFixture('evidence/omission'));
  $('btn-ve-load-withheld')?.addEventListener('click', () => loadFixture('evidence/prev_close_missing'));
  $('ve-bundle')?.addEventListener('change', (ev) => loadBundleFiles(ev.target.files).catch(() => {}));

  $('btn-diag-refresh')?.addEventListener('click', () => {
    refreshStatus().catch(() => {});
    renderDiagnostics();
  });
  $('btn-diag-probe')?.addEventListener('click', () => {
    runIsolationProbe().catch((err) => pushEvent('PROBE', 'FAILED', err.message || String(err)));
  });

  $('btn-demo-open')?.addEventListener('click', () => demoOpen().catch((err) => pushEvent('DEMO', 'FAILED', err.message || String(err))));
  $('btn-demo-fill')?.addEventListener('click', () => demoFill().catch((err) => pushEvent('DEMO', 'FAILED', err.message || String(err))));
  $('btn-demo-close')?.addEventListener('click', () => demoClose().catch((err) => pushEvent('DEMO', 'FAILED', err.message || String(err))));
  $('btn-demo-send')?.addEventListener('click', () => {
    const user = $('demo-note-user') ? $('demo-note-user').value : 'alice';
    const msg = $('demo-note-msg') ? $('demo-note-msg').value : 'hello';
    demoSend(user, msg).catch((err) => pushEvent('DEMO', 'FAILED', err.message || String(err)));
  });
  $('btn-guided-start')?.addEventListener('click', () => startGuidedWalkthrough());
  $('btn-demo-return')?.addEventListener('click', () => {
    returnToLiveBoard().catch((err) => pushEvent('LINK', 'FAILED', err.message || String(err)));
  });

  $('atk-honest')?.addEventListener('click', () => runMalloryAction('honest').catch(() => {}));
  $('atk-omit')?.addEventListener('click', () => runMalloryAction('omit').catch(() => {}));
  $('atk-inject')?.addEventListener('click', () => runMalloryAction('inject').catch(() => {}));
  $('atk-reorder')?.addEventListener('click', () => runMalloryAction('reorder').catch(() => {}));
  $('atk-rewind')?.addEventListener('click', () => runMalloryAction('rewind').catch(() => {}));
  $('atk-withhold')?.addEventListener('click', () => runMalloryAction('withhold').catch(() => {}));
  $('atk-wrong-device')?.addEventListener('click', () => runMalloryAction('wrong_device').catch(() => {}));

  $('btn-slash-bond')?.addEventListener('click', () => slashBond().catch(() => {}));
  $('btn-download-bundle')?.addEventListener('click', () => exportEvidence());
  $('btn-copy-token')?.addEventListener('click', async () => {
    if (!state.latestToken) return;
    try {
      await navigator.clipboard.writeText(state.latestToken);
      setText('btn-copy-token', 'Copied');
      setTimeout(() => setText('btn-copy-token', 'Copy GO1 Token'), 1500);
    } catch {
      const el = $('ve-token');
      if (el) el.value = state.latestToken;
    }
  });
}

async function returnToLiveBoard() {
  if (!state.bridgeConnected) return;
  setMode(promoteMode());
  state.currentBundle = null;
  renderDemoPanel();
  await refreshStatus();
  setPolling();
}

async function doOpenEpoch() {
  if (state.locked) {
    pushEvent('EPOCH', 'REFUSED', 'Read-only lock is active.');
    return;
  }
  if (state.mode === 'SIMULATION') {
    await demoOpen();
    return;
  }
  const res = await apiFetch('/api/epoch/open', { method: 'POST', body: '{}', timeoutMs: 20000 });
  if (!res.ok) {
    pushEvent('EPOCH', 'FAILED', res.error);
    throw new BridgeError(res.error || 'open failed', res);
  }
  state.currentOpen = res.data ? res.data.open : null;
  state.currentBundle = null;
  pushEvent('EPOCH', 'OPENED', `epoch ${state.currentOpen && state.currentOpen.body ? state.currentOpen.body.epoch : '—'}`);
  await refreshStatus({ silent: true });
}

async function slashBond() {
  if (!state.currentBundle) return;
  const status = $('slash-status');
  const deviceId = state.deviceId || (state.currentBundle.device_public_key ? state.currentBundle.device_public_key.device_id : '');
  const epoch = Number(
    state.currentBundle.close ? state.currentBundle.close.body.epoch : state.currentBundle.epoch_open.body.epoch,
  );
  const ordered = (state.currentBundle.accepted || []).map((a) => a.tx_id);
  let payload;
  if (state.lastCaughtCode === 'REORDERING' && ordered.length >= 2) {
    payload = { kind: 'reorder', device_id: deviceId, epoch, tx_id_a: ordered[0], tx_id_b: ordered[1] };
  } else {
    payload = { kind: 'stake', device_id: deviceId };
  }
  if (status) status.textContent = `Submitting on-chain ${payload.kind} via cast…`;
  try {
    const res = await apiFetch('/api/slash', { method: 'POST', body: JSON.stringify(payload), timeoutMs: 60000 });
    if (!res.ok) throw new BridgeError(res.error, res);
    const summary = String((res.data && res.data.cast) || JSON.stringify(res.data)).slice(0, 140);
    if (status) status.textContent = `On-chain ${payload.kind}: ${summary}`;
    pushEvent('SLASH', payload.kind.toUpperCase(), summary);
  } catch (err) {
    if (status) status.textContent = `Slash failed: ${err.message || err}`;
    pushEvent('SLASH', 'FAILED', err.message || String(err));
  }
}

async function runIsolationProbe() {
  const out = $('dg-probe-output');
  if (out) out.textContent = 'Running probe — waiting for device…';
  const res = await apiFetch('/api/probe/live-trap', { method: 'POST', body: '{}', timeoutMs: 30000 });
  if (!res.ok) {
    if (out) out.textContent = `Probe failed (${res.kind}): ${res.error}`;
    pushEvent('PROBE', 'FAILED', res.error);
    return;
  }
  const r = res.data || {};
  state.lastProbe = r;
  const text = [
    `Sv32 trap #${r.traps_caught || 1}`,
    `attacker PID: ${r.attacker_pid ?? 'not reported'}`,
    `fault VA: ${r.fault_va ?? 'not reported'}`,
    `keystore denied: ${r.keystore_denied ?? 'not reported'}`,
    `i2c denied: ${r.i2c_denied ?? 'not reported'}`,
    `epoch: ${r.epoch ?? 'not reported'} (intact: ${r.epoch_intact ?? 'not reported'})`,
  ].join('\n');
  if (out) out.textContent = text;
  setText('dg-keystore', `probe result — denied: ${r.keystore_denied ?? 'not reported'} (key bytes never printed)`);
  setText('dg-pids', `sacrificial PID ${r.attacker_pid ?? 'not reported'} faulted; epoch ${r.epoch ?? '—'} intact: ${r.epoch_intact ?? 'not reported'}`);
  setText('dg-bio', 'probe did not report BIO grants (NO TELEMETRY)');
  setText('dg-oled', 'probe did not report a confirmed OLED frame (NO TELEMETRY)');
  pushEvent('PROBE', 'COMPLETED', `Sv32 trap #${r.traps_caught || 1} · epoch ${r.epoch ?? '—'}`);
}

async function loadFixture(relDir) {
  const st = $('ve-state');
  if (st) {
    st.dataset.state = 'loading';
    st.textContent = `Loading ${relDir}…`;
  }
  const files = await fetchBundleFromRepo(relDir);
  const vr = await verifyBundle(files);
  const complete = bundleIsComplete(files);
  const summary = deriveVerificationSummary({ kind: 'bundle', vr, complete });
  applyVerification(summary, `=== ${relDir} ===\n${vr.lines.join('\n')}`);
  pushEvent('VERIFY', summary.overall, relDir);
}

async function loadBundleFiles(fileList) {
  const map = { receipts: [] };
  for (const file of fileList || []) {
    const txt = await file.text();
    if (file.name.match(/^\d+\.json$/)) {
      map.receipts.push([file.name, JSON.parse(txt)]);
    } else {
      map[file.name] = JSON.parse(txt);
    }
  }
  const vr = await verifyBundle(map);
  const complete = bundleIsComplete(map);
  const summary = deriveVerificationSummary({ kind: 'bundle', vr, complete });
  applyVerification(summary, vr.lines.join('\n'));
  pushEvent('VERIFY', summary.overall, 'Uploaded bundle');
}

function locatorParts(raw) {
  const value = String(raw || '').trim();
  if (!value) return null;
  const m = value.match(/^GO1C:(\d+):(\d+):([0-9A-Fa-f]{12}):([0-9A-Fa-f]{12})$/);
  if (!m) return null;
  return { epoch: Number(m[1]), seq: Number(m[2]), tx12: m[3].toUpperCase(), root12: m[4].toUpperCase() };
}

async function runVerifyToken() {
  const token = $('ve-token') ? $('ve-token').value.trim() : '';
  if (!token) return;
  const pinned = state.pinnedFp || '';
  const extra = state.currentBundle
    ? {
        'device_public_key.json': state.currentBundle.device_public_key,
        'close.json': state.currentBundle.close,
        'accepted.json': state.currentBundle.accepted,
        'executed_block.json': { executed_tx_ids: state.currentBundle.accepted.map((a) => a.tx_id) },
      }
    : {};
  const st = $('ve-state');
  if (st) {
    st.dataset.state = 'loading';
    st.textContent = 'Verifying receipt…';
  }
  const vr = await verifyStandaloneReceipt(token, extra, { pinnedFingerprint: pinned || undefined });
  const summary = deriveVerificationSummary({ kind: 'token', vr, complete: false });
  applyVerification(summary, vr.lines.join('\n'));
  pushEvent('VERIFY', summary.overall, 'Full receipt token');
}

async function runVerifyLocator() {
  const raw = $('ve-locator') ? $('ve-locator').value : '';
  const parts = locatorParts(raw);
  const st = $('ve-state');
  if (!parts) {
    const summary = deriveVerificationSummary({ kind: 'locator', vr: null, complete: false });
    summary.rows[0].result = 'INVALID (malformed locator)';
    summary.overall = 'INVALID';
    applyVerification(summary, 'Malformed compact locator. Expected GO1C:<epoch>:<seq>:<tx12>:<root12>.');
    return;
  }
  let lookupNote = 'No bridge connection: the locator format was parsed, but no full receipt was loaded.';
  if (state.bridgeConnected) {
    const res = await apiFetch(
      `/api/receipt/lookup?epoch=${encodeURIComponent(parts.epoch)}&seq=${encodeURIComponent(parts.seq)}`,
      { timeoutMs: 15000 },
    );
    if (res.ok && res.data && res.data.token) {
      const el = $('ve-token');
      if (el) el.value = res.data.token;
      await runVerifyToken();
      return;
    }
    lookupNote = res.ok
      ? 'The bridge resolved the locator but returned no full receipt token.'
      : `Locator lookup failed: ${res.error}`;
    if (st) {
      st.dataset.state = 'error';
      st.textContent = lookupNote;
    }
  }
  const summary = deriveVerificationSummary({ kind: 'locator', vr: null, complete: false });
  applyVerification(summary, `${lookupNote}\nLocator: ${raw.trim()}`);
  pushEvent('VERIFY', summary.overall, `locator ${parts.epoch}:${parts.seq}`);
}

async function runVerify() {
  const locator = $('ve-locator') ? $('ve-locator').value.trim() : '';
  const token = $('ve-token') ? $('ve-token').value.trim() : '';
  if (locator) {
    await runVerifyLocator();
    return;
  }
  if (token) {
    await runVerifyToken();
    return;
  }
  const st = $('ve-state');
  if (st) {
    st.dataset.state = 'empty';
    st.textContent = 'Paste a GO1 token, a GO1C locator, or upload an epoch bundle first.';
  }
}

/* ------------------------------------------------------------------ */
/* boot                                                                */
/* ------------------------------------------------------------------ */

async function loadVerdicts() {
  try {
    const res = await fetch('./verdicts.json', { cache: 'no-store' });
    if (res.ok) verdicts = await res.json();
  } catch {
    verdicts = {};
  }
}

function applyStoredPrefs() {
  const stored = localStorage.getItem('glass_reduced_motion');
  const osReduce = typeof matchMedia === 'function' && matchMedia('(prefers-reduced-motion: reduce)').matches;
  if (stored === '1' || (stored === null && osReduce)) {
    document.body.classList.add('reduced-motion');
  }
  const motion = $('set-motion');
  if (motion) motion.checked = document.body.classList.contains('reduced-motion');
}

async function init() {
  applyStoredPrefs();
  initTabs();
  bindActions();
  initSettings();
  await loadVerdicts();
  resetVerification();
  renderEvents();
  renderPinState();
  renderHeader();
  renderOverview();
  renderEpochScreen();
  renderDiagnostics();
  renderReceipts();
  renderDemoPanel();
  updateByteCounter();
  startAgeClock();
  initChipMap().catch(() => {});
  initGuidedRun().catch(() => {});

  const hashScreen = window.location.hash.replace(/^#/, '');
  switchScreen(SCREEN_SET.has(hashScreen) ? hashScreen : 'overview');

  let info = null;
  const infoRes = await apiFetch('/api/info', { timeoutMs: 4000 });
  if (infoRes.ok && infoRes.data) info = infoRes.data;

  if (info) {
    state.bridgeConnected = true;
    state.bridgeLabel = info.mode || 'LOCAL EMULATOR';
    state.readOnly = Boolean(info.readOnly);
    state.fingerprint = info.fingerprint || '';
    state.deviceId = info.deviceId || '';
    // Never claim REAL BOARD before a signed status handshake succeeds.
    setMode('LOCAL EMULATOR');
    applyReadOnly();
    renderHeader();
    renderOverview();
    pushEvent('LINK', 'BRIDGE', `Bridge answered /api/info (${state.bridgeLabel}${state.readOnly ? ', read-only' : ''})`);
    if (info.enrolled) {
      await refreshStatus();
      setPolling();
    } else {
      state.link = 'DISCONNECTED';
      renderHeader();
      renderOverview();
      pushEvent('LINK', 'NOT ENROLLED', 'Bridge reachable but no device descriptor is enrolled.');
    }
    if (!state.status) {
      const msg = $('epoch-state-msg');
      if (msg) {
        msg.dataset.state = 'error';
        msg.textContent = 'Bridge reachable but the device did not answer status. Check the USB HID connection.';
      }
    }
  } else {
    state.bridgeConnected = false;
    state.link = 'DISCONNECTED';
    setMode('DISCONNECTED');
    renderHeader();
    renderOverview();
    pushEvent('LINK', 'NO BRIDGE', 'No local bridge answered /api/info. Demo Lab runs the labelled simulation.');
    const msg = $('epoch-state-msg');
    if (msg) {
      msg.dataset.state = 'empty';
      msg.textContent = 'No bridge connection. Demo Lab can run a simulation that never touches a device.';
    }
  }

  if (state.judgeAutoplay) {
    startGuidedWalkthrough().catch(() => {});
  }
}

init().catch((err) => {
  const st = $('ve-state');
  if (st) {
    st.dataset.state = 'error';
    st.textContent = `Initialization failed: ${(err && err.message) || err}`;
  }
});

/* Pure helpers exported for tooling and for the DOM-free test harness. */
export {
  apiFetch,
  capabilityLabel,
  deriveVerificationSummary,
  evaluatePin,
  fingerprintMatches,
  locatorParts,
};
