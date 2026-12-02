let csrf = document.querySelector('meta[name="csrf-token"]')?.content || '';
const counters = new Map();
const histories = new Map();
const HISTORY_LIMIT = 60;
const LIVE_VIEW_STATE_KEY = 'vpn-dashboard-live-view-state';
// Live counters can arrive through both the status poll and the telemetry
// stream.  Do not turn a near-duplicate snapshot into a multi-gigabit spike
// just because the two responses were received a few milliseconds apart.
// Socket.IO may deliver several counter updates between graph ticks.  Rates
// are deliberately averaged over the same five-second window shown to the
// operator; shorter deltas turn normal counter updates into false multi-Gbps
// spikes.
const MIN_RATE_SAMPLE_INTERVAL_MS = 5000;
const THEME_STORAGE_KEY = 'vpn-dashboard-theme';
const THEME_MODES = new Set(['standard', 'dark', 'light', 'system']);
let pollingFailures = 0;
let pollingInFlight = false;
let statusPollQueued = false;
let lastLiveSnapshotAt = 0;
let latestLiveSessions = null;
let liveSnapshotVersion = 0;
const LIVE_SNAPSHOT_FRESHNESS_MS = 10_000;
let realtimeSource = null;
let socketIoSource = null;
let realtimeReconnectTimer = null;
let realtimeConnectionState = 'connecting';
let realtimeTransport = 'sse';
let socketIoEngine = 'polling';
let socketIoHealth = null;
let latestTelemetryStatus = {};
let pageReloadScheduled = false;
let pageSyncPending = false;
let terminationAttempt = null;
let sessionReauthentication = null;
let stepUpCompletion = null;
let stepUpPromise = null;

const $ = (selector, root = document) => root.querySelector(selector);
const $$ = (selector, root = document) => [...root.querySelectorAll(selector)];
const getDialog = (id) => document.getElementById(id);

function readThemePreference() {
  try {
    const value = localStorage.getItem(THEME_STORAGE_KEY);
    return THEME_MODES.has(value) ? value : 'standard';
  } catch (_) {
    return 'standard';
  }
}

function themeColor(theme) {
  if (theme === 'light') return '#f7fafc';
  if (theme === 'dark') return '#080d12';
  if (theme === 'system') return window.matchMedia?.('(prefers-color-scheme: light)').matches ? '#f7fafc' : '#111a21';
  return '#121a21';
}

function applyTheme(preference, persist = false) {
  const theme = THEME_MODES.has(preference) ? preference : 'standard';
  const resolved = theme === 'light' || (theme === 'system' && window.matchMedia?.('(prefers-color-scheme: light)').matches)
    ? 'light'
    : (theme === 'dark' ? 'dark' : 'standard');
  document.documentElement.dataset.theme = theme;
  document.documentElement.dataset.themeResolved = resolved;
  document.documentElement.style.colorScheme = theme === 'light' ? 'light' : theme === 'system' ? 'light dark' : 'dark';
  document.querySelector('meta[name="theme-color"]')?.setAttribute('content', themeColor(theme));
  $$('[data-theme-choice]').forEach((choice) => {
    const selected = choice.dataset.themeChoice === theme;
    choice.setAttribute('aria-pressed', String(selected));
    choice.classList.toggle('selected', selected);
  });
  if (persist) {
    try { localStorage.setItem(THEME_STORAGE_KEY, theme); } catch (_) { /* preference is optional */ }
  }
}

applyTheme(readThemePreference());

function setStatus(form, text, error = false) {
  const node = $('.form-status', form);
  if (!node) return;
  node.textContent = text;
  node.classList.toggle('error', error);
}

function setBusy(form, busy) {
  $$('button, input', form).forEach((control) => { control.disabled = busy; });
  form.setAttribute('aria-busy', String(busy));
  if (!busy && pageSyncPending) scheduleAutomaticPageSync();
}

function openDialog(id) {
  const modal = getDialog(id);
  $('.form-status', modal)?.replaceChildren();
  modal.showModal();
}

function requestSensitiveActionStepUp(message) {
  if (stepUpPromise) return stepUpPromise;
  const form = $('#session-reauthenticate-form');
  if (!form) return Promise.resolve(false);
  form.reset();
  openDialog('session-reauthenticate-dialog');
  setStatus(form, message);
  $('#session-reauthenticate-password')?.focus();
  stepUpPromise = new Promise((resolve) => { stepUpCompletion = resolve; });
  return stepUpPromise;
}

function finishSensitiveActionStepUp(accepted) {
  if (!stepUpCompletion) return;
  const resolve = stepUpCompletion;
  stepUpCompletion = null;
  stepUpPromise = null;
  resolve(accepted);
}

$('#session-reauthenticate-dialog')?.addEventListener('close', () => {
  finishSensitiveActionStepUp(false);
});

function toast(message, type = 'success') {
  const region = $('.toast-region');
  if (!region) return;
  const item = document.createElement('div');
  item.className = `toast ${type}`;
  item.innerHTML = `<span aria-hidden="true">${type === 'error' ? '!' : '✓'}</span><p></p>`;
  $('p', item).textContent = message;
  region.appendChild(item);
  requestAnimationFrame(() => item.classList.add('visible'));
  setTimeout(() => {
    item.classList.remove('visible');
    setTimeout(() => item.remove(), 250);
  }, 4200);
}

async function api(url, options = {}) {
  const { preserveSessionOnUnauthorized = false, preserveSessionOnRedirect = false, ...requestOptions } = options;
  const requestCsrf = csrf;
  const headers = new Headers(requestOptions.headers || {});
  headers.set('X-CSRF-Token', requestCsrf);
  if (requestOptions.body && typeof requestOptions.body !== 'string') {
    headers.set('Content-Type', 'application/json');
    requestOptions.body = JSON.stringify(requestOptions.body);
  }
  const requestUrl = new URL(url, location.href);
  const sameOriginApiRequest = requestUrl.origin === location.origin
    && requestUrl.pathname.startsWith('/api/');
  // Status is a live telemetry endpoint.  Explicitly bypass intermediary and
  // browser caches so cumulative RouterOS counters are sampled on every poll.
  const fetchOptions = {
    ...requestOptions,
    headers,
    credentials: 'same-origin',
    // Do not let fetch follow an API redirect to a Cloudflare Access challenge:
    // the resulting cross-origin HTML is opaque to the dashboard and otherwise
    // looks like a JSON/network failure forever. Let the browser perform the
    // top-level request so Access can reauthenticate and return to this view.
    ...(sameOriginApiRequest ? { redirect: 'manual' } : {}),
    ...(['/api/status', '/api/certificate-settings'].includes(url) ? { cache: 'no-store' } : {}),
  };
  let response = await fetch(url, fetchOptions);
  if (sameOriginApiRequest && response.type === 'opaqueredirect') {
    if (!preserveSessionOnRedirect) {
      const returnPath = `${location.pathname}${location.search}${location.hash}`;
      location.replace(returnPath);
    }
    throw new Error('Dashboard access expired. Reconnecting securely…');
  }
  if (response.status === 401 && !preserveSessionOnUnauthorized) {
    // Session rotation invalidates the old cookie immediately. A telemetry
    // request already in flight can therefore receive 401 while reauth is
    // replacing that cookie. Wait for the rotation and retry that stale
    // request once with the new cookie and CSRF token instead of navigating
    // away and aborting the successful reauthentication response.
    if (sessionReauthentication) await sessionReauthentication;
    if (csrf !== requestCsrf) {
      headers.set('X-CSRF-Token', csrf);
      response = await fetch(url, fetchOptions);
    }
  }
  if (response.status === 401 && !preserveSessionOnUnauthorized) {
    location.assign('/login');
    throw new Error('Your session expired. Please sign in again.');
  }
  return response;
}

async function resultOrError(response) {
  if (response.ok) return response;
  let message = `Request failed (${response.status})`;
  try { message = (await response.json()).error || message; } catch (_) { /* response was not JSON */ }
  const error = new Error(message);
  error.status = response.status;
  throw error;
}

async function refreshCertificateMigrationPanel() {
  const currentPanel = $('.migration-panel');
  if (!currentPanel) throw new Error('Certificate replacement panel is unavailable.');

  const response = await api('/dashboard', { headers: { Accept: 'text/html' }, cache: 'no-store' });
  if (!response.ok) throw new Error('Could not refresh certificate replacement status.');
  const documentText = await response.text();
  const refreshedDocument = new DOMParser().parseFromString(documentText, 'text/html');
  const refreshedPanel = $('.migration-panel', refreshedDocument);
  if (!refreshedPanel) throw new Error('Certificate replacement status was missing from the response.');

  currentPanel.replaceWith(refreshedPanel);
}

async function downloadResponse(response, fallback, suppliedBlob = null) {
  const disposition = response.headers.get('content-disposition') || '';
  const match = disposition.match(/filename="([^"]+)"/);
  const blob = suppliedBlob || await response.blob();
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = match?.[1] || fallback;
  document.body.appendChild(link);
  link.click();
  link.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

async function copyText(value) {
  if (navigator.clipboard?.writeText) {
    await navigator.clipboard.writeText(value);
    return;
  }
  const field = document.createElement('textarea');
  field.value = value;
  field.setAttribute('readonly', '');
  field.style.position = 'fixed';
  field.style.opacity = '0';
  document.body.appendChild(field);
  field.select();
  document.execCommand('copy');
  field.remove();
}

function formatRouterUptime(value) {
  const raw = String(value || '').trim();
  const match = raw.match(/^(?:(\d+)w)?(?:(\d+)d)?(?:(\d+)h)?(?:(\d+)m)?(?:(\d+)s)?$/);
  if (!raw || !match) return raw || 'unknown';
  const [, weeks = 0, days = 0, hours = 0, minutes = 0, seconds = 0] = match;
  const dayTotal = Number(weeks) * 7 + Number(days);
  const clock = [hours, minutes, seconds].map((part) => String(part).padStart(2, '0')).join(':');
  return `${dayTotal ? `${dayTotal}d ` : ''}${clock}s`;
}

function formatBytes(value) {
  let size = Math.max(0, Number(value) || 0);
  const units = ['B', 'KB', 'MB', 'GB', 'TB'];
  let unit = 0;
  while (size >= 1024 && unit < units.length - 1) { size /= 1024; unit += 1; }
  const digits = size >= 100 || unit === 0 ? 0 : 1;
  return `${size.toFixed(digits)} ${units[unit]}`;
}

function formatRate(bytesPerSecond) {
  const bits = Math.max(0, bytesPerSecond * 8);
  if (bits < 1000) return `${Math.round(bits)} bps`;
  if (bits < 1000000) return `${(bits / 1000).toFixed(bits >= 100000 ? 0 : 1)} Kbps`;
  return `${(bits / 1000000).toFixed(bits >= 100000000 ? 0 : 1)} Mbps`;
}

function formatPacketRate(packetsPerSecond) {
  const packets = Math.max(0, Number(packetsPerSecond) || 0);
  if (packets < 1000) return `${Math.round(packets)} p/s`;
  if (packets < 1000000) return `${(packets / 1000).toFixed(packets >= 100000 ? 0 : 1)}K p/s`;
  return `${(packets / 1000000).toFixed(packets >= 100000000 ? 0 : 1)}M p/s`;
}

function node(tag, className, text) {
  const item = document.createElement(tag);
  if (className) item.className = className;
  if (text !== undefined) item.textContent = text;
  return item;
}

function svgIcon(name, extraClass = '') {
  const svg = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
  svg.setAttribute('class', `wb-icon ${extraClass}`.trim());
  svg.setAttribute('aria-hidden', 'true');
  svg.setAttribute('focusable', 'false');
  const use = document.createElementNS('http://www.w3.org/2000/svg', 'use');
  use.setAttribute('href', `#i-${name}`);
  svg.append(use);
  return svg;
}

function fact(label, value, className = '') {
  const wrapper = node('div');
  wrapper.append(node('dt', '', label), node('dd', className, value));
  return wrapper;
}

function buildTrafficGraph(title, canvasAttribute, legendItems) {
  const panel = node('section', 'traffic-graph');
  const header = node('header');
  header.append(node('strong', '', title), node('span', '', 'Live · 5 second samples'));
  const canvas = node('canvas');
  canvas.setAttribute(canvasAttribute, '');
  canvas.setAttribute('aria-label', `${title} for this OpenVPN connection`);
  canvas.textContent = `${title} is shown when canvas is supported.`;
  const legend = node('div', 'graph-legend');
  legendItems.forEach(({ direction, attribute, value, label }) => {
    const item = node('span', `graph-${direction}`);
    item.append(node('i'), node('strong', '', value), node('small', '', label));
    $('strong', item).setAttribute(attribute, '');
    legend.append(item);
  });
  panel.append(header, canvas, legend);
  return panel;
}

function buildTrafficGraphs() {
  const graphs = node('div', 'session-graphs');
  graphs.dataset.graphView = 'both';
  graphs.setAttribute('aria-label', 'Live connection traffic');
  const controls = node('div', 'graph-controls');
  controls.setAttribute('role', 'group');
  controls.setAttribute('aria-label', 'Visible traffic graphs');
  controls.append(node('span', '', 'Show'));
  [['both', 'Both'], ['bytes', 'Bytes'], ['packets', 'Packets']].forEach(([value, label]) => {
    const button = node('button', '', label);
    button.type = 'button';
    button.dataset.graphView = value;
    button.setAttribute('aria-pressed', String(value === 'both'));
    controls.append(button);
  });
  const bytes = buildTrafficGraph('Byte Graph', 'data-byte-graph', [
    { direction: 'tx', attribute: 'data-graph-tx-rate', value: '0 bps', label: 'Tx' },
    { direction: 'rx', attribute: 'data-graph-rx-rate', value: '0 bps', label: 'Rx' },
  ]);
  bytes.dataset.graphType = 'bytes';
  const packets = buildTrafficGraph('Packet Graph', 'data-packet-graph', [
    { direction: 'tx', attribute: 'data-graph-tx-packets', value: '0 p/s', label: 'Tx Packet' },
    { direction: 'rx', attribute: 'data-graph-rx-packets', value: '0 p/s', label: 'Rx Packet' },
  ]);
  packets.dataset.graphType = 'packets';
  graphs.append(
    controls,
    bytes,
    packets,
  );
  return graphs;
}

function niceCeiling(value) {
  if (!Number.isFinite(value) || value <= 0) return 1;
  const magnitude = 10 ** Math.floor(Math.log10(value));
  const normalized = value / magnitude;
  const step = normalized <= 1 ? 1 : normalized <= 2 ? 2 : normalized <= 5 ? 5 : 10;
  return step * magnitude;
}

function drawGraph(canvas, samples, txKey, rxKey, formatter) {
  if (!canvas) return;
  const width = Math.max(260, canvas.clientWidth || 260);
  const height = Math.max(130, canvas.clientHeight || 130);
  const dpr = Math.min(window.devicePixelRatio || 1, 2);
  const pixelWidth = Math.round(width * dpr);
  const pixelHeight = Math.round(height * dpr);
  if (canvas.width !== pixelWidth || canvas.height !== pixelHeight) {
    canvas.width = pixelWidth;
    canvas.height = pixelHeight;
  }
  const context = canvas.getContext('2d');
  if (!context) return;
  context.setTransform(dpr, 0, 0, dpr, 0, 0);
  context.clearRect(0, 0, width, height);

  const left = 4;
  const right = 64;
  const top = 8;
  const bottom = 8;
  const graphWidth = Math.max(1, width - left - right);
  const graphHeight = Math.max(1, height - top - bottom);
  const maximum = niceCeiling(Math.max(1, ...samples.flatMap((sample) => [sample[txKey], sample[rxKey]])));
  context.font = '11px "Segoe UI", Arial, sans-serif';
  context.textBaseline = 'middle';
  for (let line = 0; line <= 4; line += 1) {
    const y = top + (graphHeight * line) / 4;
    context.strokeStyle = '#3b4750';
    context.lineWidth = 1;
    context.beginPath();
    context.moveTo(left, Math.round(y) + 0.5);
    context.lineTo(left + graphWidth, Math.round(y) + 0.5);
    context.stroke();
    context.fillStyle = '#c6d0d6';
    context.fillText(formatter(maximum * (1 - line / 4)), left + graphWidth + 7, y);
  }

  const drawSeries = (key, color) => {
    context.strokeStyle = color;
    context.lineWidth = 1.5;
    context.beginPath();
    samples.forEach((sample, index) => {
      const x = left + (graphWidth * index) / Math.max(HISTORY_LIMIT - 1, 1);
      const y = top + graphHeight - (Math.max(0, sample[key]) / maximum) * graphHeight;
      if (index === 0) context.moveTo(x, y);
      else context.lineTo(x, y);
    });
    context.stroke();
  };
  drawSeries(txKey, '#20a8ed');
  drawSeries(rxKey, '#35c819');
  canvas.dataset.samples = String(samples.length);
}

function updateGraphs(card, rates) {
  const sessionId = card.dataset.sessionId;
  const samples = histories.get(sessionId) || [];
  samples.push(rates);
  if (samples.length > HISTORY_LIMIT) samples.splice(0, samples.length - HISTORY_LIMIT);
  histories.set(sessionId, samples);
  $('[data-graph-tx-rate]', card).textContent = formatRate(rates.txBytes);
  $('[data-graph-rx-rate]', card).textContent = formatRate(rates.rxBytes);
  $('[data-graph-tx-packets]', card).textContent = formatPacketRate(rates.txPackets);
  $('[data-graph-rx-packets]', card).textContent = formatPacketRate(rates.rxPackets);
  drawGraph($('[data-byte-graph]', card), samples, 'txBytes', 'rxBytes', formatRate);
  drawGraph($('[data-packet-graph]', card), samples, 'txPackets', 'rxPackets', formatPacketRate);
}

document.addEventListener('click', (event) => {
  const button = event.target.closest('[data-graph-view]');
  const graphs = button?.closest('.session-graphs');
  if (!button || !graphs) return;
  const selected = button.dataset.graphView;
  graphs.dataset.graphView = selected;
  $$('[data-graph-view]', graphs).forEach((option) => {
    option.setAttribute('aria-pressed', String(option === button));
  });
});

function buildSessionCard(session) {
  const list = $('[data-active-session-list]');
  const canManageSessions = list?.dataset.canManageSessions === 'true';
  const card = node('article', 'session-card');
  card.dataset.sessionId = session.id;
  card.dataset.sessionUser = session.name || '';
  card.dataset.sessionEncoding = session.encoding || 'OpenVPN';
  card.dataset.rx = String(session.rx_bytes || 0);
  card.dataset.tx = String(session.tx_bytes || 0);
  card.dataset.rxPackets = String(session.rx_packets || 0);
  card.dataset.txPackets = String(session.tx_packets || 0);

  const main = node('div', 'session-main');
  const orb = node('div', 'live-orb');
  orb.setAttribute('aria-hidden', 'true');
  orb.append(svgIcon('session'));
  const copy = node('div');
  const sessionState = node('small', 'session-state', `Connected securely · ${card.dataset.sessionEncoding}`);
  sessionState.dataset.sessionState = '';
  copy.append(node('strong', '', session.name || 'Unknown user'), sessionState);
  if (canManageSessions && String(session.id || '')) {
    const selectLabel = node('label', 'session-select-control');
    const select = node('input');
    select.type = 'checkbox';
    select.dataset.sessionSelect = '';
    select.value = String(session.id);
    select.setAttribute('aria-label', `Select active connection for ${session.name || 'Unknown user'}`);
    selectLabel.append(select, node('span', 'sr-only', 'Select active connection'));
    main.append(selectLabel);
  }
  main.append(orb, copy);

  const facts = node('dl', 'session-facts');
  facts.append(
    fact('VPN address', session.vpn_address || '—'),
    fact('Source', session.source_address || '—'),
    fact('Uptime', session.uptime || '—', 'session-uptime'),
  );
  const traffic = node('div');
  traffic.append(node('dt', '', 'Traffic'));
  const trafficValue = node('dd');
  const rxRate = node('span', 'rx-rate', '↓ 0 bps');
  const txRate = node('span', 'tx-rate', '↑ 0 bps');
  const totals = node('small', 'traffic-totals', `↓ ${formatBytes(session.rx_bytes)} · ↑ ${formatBytes(session.tx_bytes)}`);
  trafficValue.append(rxRate, document.createTextNode(' · '), txRate, totals);
  traffic.append(trafficValue);
  facts.append(traffic);

  const terminate = canManageSessions
    ? node('button', 'terminate-button')
    : node('span', 'read-only-note session-read-only', 'Session control restricted');
  if (canManageSessions) {
    terminate.type = 'button';
    terminate.dataset.terminate = '';
    terminate.dataset.sessionId = session.id;
    terminate.append(svgIcon('remove'), node('span', '', 'Terminate'));
  }
  card.append(main, facts, terminate, buildTrafficGraphs());
  return card;
}

function buildOfflineState() {
  const state = node('div', 'empty session-empty');
  const icon = node('span', 'offline-icon');
  icon.setAttribute('aria-hidden', 'true');
  icon.append(svgIcon('session'));
  const copy = node('div');
  copy.append(node('strong', '', 'No devices connected'), node('small', '', 'Connections will appear here automatically.'));
  state.append(icon, copy);
  return state;
}

const selectedSessionIds = new Set();
let sessionReviewQueue = null;

function setSessionBulkStatus(message) {
  const status = $('[data-session-bulk-status]');
  if (status) status.textContent = message;
}

function activeSessionCards() {
  return $$('.session-card', $('[data-active-session-list]') || undefined);
}

function sessionReviewPendingIds(queue = sessionReviewQueue) {
  if (!queue) return [];
  return queue.ids.filter((id) => !queue.completed.has(id) && !queue.skipped.has(id));
}

function renderSessionBulkReview() {
  const panel = $('[data-session-bulk-review]');
  if (!panel) return;
  if (!sessionReviewQueue) {
    panel.hidden = true;
    $('[data-session-bulk-review-list]', panel)?.replaceChildren();
    return;
  }

  const queue = sessionReviewQueue;
  const list = $('[data-session-bulk-review-list]', panel);
  const pending = sessionReviewPendingIds(queue);
  const cards = activeSessionCards();
  list?.replaceChildren(...queue.ids.map((id) => {
    const card = cards.find((item) => item.dataset.sessionId === id);
    const item = node('li', 'session-review-item');
    const name = card?.dataset.sessionUser || 'VPN device';
    const state = queue.completed.has(id)
      ? 'Disconnected after individual review'
      : queue.skipped.has(id)
        ? 'No longer active · skipped'
        : queue.currentId === id
          ? 'Review open'
          : 'Awaiting individual review';
    item.append(node('strong', '', name), node('span', '', state));
    return item;
  }));

  const progress = $('[data-session-bulk-progress]', panel);
  const reviewed = queue.completed.size;
  const skipped = queue.skipped.size;
  if (progress) {
    progress.textContent = pending.length
      ? `${reviewed} of ${queue.ids.length} individually disconnected · ${skipped} ended before review · ${pending.length} awaiting a separate review.`
      : `Review queue complete · ${reviewed} individually disconnected · ${skipped} ended before review. No batch disconnect was sent.`;
  }
  const next = $('[data-session-review-next]', panel);
  const nextId = pending[0];
  const nextCard = nextId && cards.find((item) => item.dataset.sessionId === nextId);
  const nextTerminate = nextCard && $('[data-terminate]', nextCard);
  if (next) next.disabled = Boolean(queue.currentId) || !nextId || !nextCard
    || nextCard.classList.contains('session-stale') || nextTerminate?.disabled === true;
  panel.hidden = false;
}

function updateSessionSelectionControls() {
  const list = $('[data-active-session-list]');
  const controls = $('[data-session-bulk-controls]');
  if (!list || !controls) return;
  const cards = activeSessionCards();
  const selectable = [];
  cards.forEach((card) => {
    const input = $('[data-session-select]', card);
    if (!input) return;
    input.checked = selectedSessionIds.has(card.dataset.sessionId);
    input.disabled = card.classList.contains('session-stale');
    if (!input.disabled) selectable.push(input);
  });

  const selectedCards = cards.filter((card) => selectedSessionIds.has(card.dataset.sessionId));
  const staleSelection = selectedCards.some((card) => card.classList.contains('session-stale'));
  const count = $('[data-session-selection-count]', controls);
  const clear = $('[data-session-selection-clear]', controls);
  const review = $('[data-session-review-selected]', controls);
  const selectAll = $('[data-session-select-all]', controls);
  if (count) count.textContent = `${selectedSessionIds.size} selected`;
  if (clear) clear.disabled = selectedSessionIds.size === 0;
  if (review) review.disabled = selectedSessionIds.size === 0
    || selectedCards.length !== selectedSessionIds.size || staleSelection || Boolean(sessionReviewQueue);
  if (selectAll) {
    const selectedSelectable = selectable.filter((input) => selectedSessionIds.has(input.value)).length;
    selectAll.disabled = selectable.length === 0;
    selectAll.checked = selectable.length > 0 && selectedSelectable === selectable.length;
    selectAll.indeterminate = selectedSelectable > 0 && selectedSelectable < selectable.length;
  }
}

function reconcileSessionSelection(activeIds) {
  const removed = [...selectedSessionIds].filter((id) => !activeIds.has(id));
  if (!removed.length) return;
  removed.forEach((id) => {
    selectedSessionIds.delete(id);
    if (sessionReviewQueue?.ids.includes(id) && !sessionReviewQueue.completed.has(id)) {
      sessionReviewQueue.skipped.add(id);
      if (sessionReviewQueue.currentId === id) sessionReviewQueue.currentId = null;
    }
  });
  const noun = removed.length === 1 ? 'connection ended' : 'connections ended';
  setSessionBulkStatus(`${removed.length} selected ${noun} and ${removed.length === 1 ? 'was' : 'were'} removed. Any pending review was skipped; remaining connections still require individual review.`);
}

function cancelSessionBulkReview(message = '') {
  if (!sessionReviewQueue) return;
  sessionReviewQueue = null;
  renderSessionBulkReview();
  updateSessionSelectionControls();
  if (message) setSessionBulkStatus(message);
}

function beginSessionBulkReview() {
  const cards = activeSessionCards();
  const selected = cards.filter((card) => selectedSessionIds.has(card.dataset.sessionId));
  if (!selected.length || selected.length !== selectedSessionIds.size) {
    setSessionBulkStatus('The live session list changed. Select the active connections again before reviewing.');
    return;
  }
  if (selected.some((card) => card.classList.contains('session-stale') || $('[data-session-select]', card)?.disabled)) {
    setSessionBulkStatus('Live connection data is delayed. Wait for a fresh RouterOS update before reviewing disconnects.');
    return;
  }
  sessionReviewQueue = {
    ids: selected.map((card) => card.dataset.sessionId),
    completed: new Set(),
    skipped: new Set(),
    currentId: null,
  };
  setSessionBulkStatus('Review queue ready. Nothing has changed; each connection needs its own impact review and confirmation.');
  renderSessionBulkReview();
  updateSessionSelectionControls();
  $('[data-session-bulk-review]')?.focus();
}

function reviewNextSession() {
  const queue = sessionReviewQueue;
  if (!queue || queue.currentId) return;
  const id = sessionReviewPendingIds(queue)[0];
  if (!id) {
    renderSessionBulkReview();
    return;
  }
  const card = activeSessionCards().find((item) => item.dataset.sessionId === id);
  const terminate = card && $('[data-terminate]', card);
  if (!card || !terminate) {
    queue.skipped.add(id);
    selectedSessionIds.delete(id);
    setSessionBulkStatus('A selected connection is no longer available for review. It was skipped; verify the live list before continuing.');
    renderSessionBulkReview();
    updateSessionSelectionControls();
    return;
  }
  if (card.classList.contains('session-stale') || terminate.disabled) {
    setSessionBulkStatus('Live connection data is delayed. Wait for a fresh RouterOS update before reviewing disconnects.');
    return;
  }
  queue.currentId = id;
  setSessionBulkStatus(`Reviewing ${card.dataset.sessionUser || 'VPN device'} with the existing single-session safeguards. No other connection will be changed.`);
  renderSessionBulkReview();
  updateSessionSelectionControls();
  terminate.click();
}

function completeQueuedSessionReview(sessionId) {
  if (!sessionReviewQueue || sessionReviewQueue.currentId !== sessionId) return;
  sessionReviewQueue.completed.add(sessionId);
  sessionReviewQueue.currentId = null;
  selectedSessionIds.delete(sessionId);
  setSessionBulkStatus('This connection was disconnected after its individual review. Choose Review next session to continue, or cancel the remaining queue.');
  renderSessionBulkReview();
  updateSessionSelectionControls();
}

function updateSessionCard(card, session, timestamp) {
  $('[data-session-uptime], .session-uptime', card).textContent = session.uptime || '—';
  const previous = counters.get(session.id);
  if (previous && timestamp <= previous.timestamp) return;
  if (previous && timestamp - previous.timestamp < MIN_RATE_SAMPLE_INTERVAL_MS) {
    // Keep the last measured rate and baseline until a meaningful interval has
    // elapsed.  Totals still reflect the newest RouterOS counters below.
    $('.traffic-totals', card).textContent = `↓ ${formatBytes(session.rx_bytes)} · ↑ ${formatBytes(session.tx_bytes)}`;
    card.dataset.rx = String(session.rx_bytes || 0);
    card.dataset.tx = String(session.tx_bytes || 0);
    card.dataset.rxPackets = String(session.rx_packets || 0);
    card.dataset.txPackets = String(session.tx_packets || 0);
    return;
  }
  let rxRate = 0;
  let txRate = 0;
  let rxPacketRate = 0;
  let txPacketRate = 0;
  if (previous && timestamp > previous.timestamp) {
    const seconds = (timestamp - previous.timestamp) / 1000;
    rxRate = Math.max(0, (Number(session.rx_bytes) - previous.rx) / seconds);
    txRate = Math.max(0, (Number(session.tx_bytes) - previous.tx) / seconds);
    rxPacketRate = Math.max(0, (Number(session.rx_packets) - previous.rxPackets) / seconds);
    txPacketRate = Math.max(0, (Number(session.tx_packets) - previous.txPackets) / seconds);
  }
  counters.set(session.id, {
    rx: Number(session.rx_bytes) || 0,
    tx: Number(session.tx_bytes) || 0,
    rxPackets: Number(session.rx_packets) || 0,
    txPackets: Number(session.tx_packets) || 0,
    timestamp,
  });
  $('.rx-rate', card).textContent = `↓ ${formatRate(rxRate)}`;
  $('.tx-rate', card).textContent = `↑ ${formatRate(txRate)}`;
  $('.traffic-totals', card).textContent = `↓ ${formatBytes(session.rx_bytes)} · ↑ ${formatBytes(session.tx_bytes)}`;
  card.dataset.rx = String(session.rx_bytes || 0);
  card.dataset.tx = String(session.tx_bytes || 0);
  card.dataset.rxPackets = String(session.rx_packets || 0);
  card.dataset.txPackets = String(session.tx_packets || 0);
  updateGraphs(card, { rxBytes: rxRate, txBytes: txRate, rxPackets: rxPacketRate, txPackets: txPacketRate });
}

function syncActiveSessions(sessions, timestamp) {
  const list = $('[data-active-session-list]');
  if (!list) return;
  const activeIds = new Set(sessions.map((item) => String(item.id || '')).filter(Boolean));
  reconcileSessionSelection(activeIds);
  const previousCards = activeSessionCards();
  const focusedElement = document.activeElement;
  const focusedCard = focusedElement?.closest('.session-card');
  const focusedSessionId = focusedCard?.dataset.sessionId || '';
  const focusedSessionIndex = focusedCard ? previousCards.indexOf(focusedCard) : -1;
  const focusKind = focusedElement?.matches('[data-session-select]')
    ? 'select'
    : focusedElement?.matches('[data-terminate]')
      ? 'terminate'
      : focusedElement?.matches('button[data-graph-view]')
        ? 'graph-view'
        : '';
  const focusedGraphView = focusKind === 'graph-view' ? focusedElement.dataset.graphView : '';
  const existingIds = previousCards.map((item) => item.dataset.sessionId).sort();
  const incomingIds = [...activeIds].sort();
  if (existingIds.join('|') !== incomingIds.join('|')) {
    const scrollX = window.scrollX;
    const scrollY = window.scrollY;
    list.replaceChildren(...(sessions.length ? sessions.map(buildSessionCard) : [buildOfflineState()]));
    window.scrollTo(scrollX, scrollY);
    if (focusKind) {
      const cards = activeSessionCards();
      const sameSession = cards.find((item) => item.dataset.sessionId === focusedSessionId);
      const fallbackCard = cards[Math.min(Math.max(focusedSessionIndex, 0), cards.length - 1)];
      const targetCard = sameSession || fallbackCard;
      const focusTarget = !targetCard ? null : focusKind === 'select'
        ? $('[data-session-select]', targetCard)
        : focusKind === 'terminate'
          ? $('[data-terminate]', targetCard)
          : $$('button[data-graph-view]', targetCard)
            .find((button) => button.dataset.graphView === focusedGraphView);
      (focusTarget || list).focus({ preventScroll: true });
    }
  }
  sessions.forEach((session) => {
    const card = $$('.session-card', list).find((item) => item.dataset.sessionId === session.id);
    if (card) updateSessionCard(card, session, timestamp);
  });
  updateSessionSelectionControls();
  renderSessionBulkReview();
}

function preserveIncompleteSessionCounters(sessions) {
  const existing = new Map($$('[data-active-session-list] .session-card')
    .map((card) => [card.dataset.sessionId, card]));
  return sessions.map((session) => {
    if (session.counter_complete !== false) return session;
    const card = existing.get(String(session.id || ''));
    if (!card) return session;
    return {
      ...session,
      rx_bytes: Number(card.dataset.rx) || 0,
      tx_bytes: Number(card.dataset.tx) || 0,
      rx_packets: Number(card.dataset.rxPackets) || 0,
      tx_packets: Number(card.dataset.txPackets) || 0,
    };
  });
}

function syncUserConnectionStatuses(sessions) {
  const connectedNames = new Set(sessions.map((session) => String(session.name || '')));
  $$('.user-card[data-user-name]').forEach((card) => {
    const connected = connectedNames.has(card.dataset.userName);
    card.dataset.userConnected = String(connected);
    card.dataset.userConnectionStale = 'false';
    const status = $('[data-connection-status]', card);
    if (!status) return;
    status.className = `connection-badge ${connected ? 'online' : 'offline'}`;
    $('span', status).textContent = connected ? 'Connected' : 'Offline';
    status.disabled = !connected;
    if (connected) status.dataset.viewTarget = 'live-sessions';
    else delete status.dataset.viewTarget;
  });
  if (bulkRoot) applyBulkFilters();
}

function setUserConnectionStatusesStale(stale) {
  $$('.user-card[data-user-name]').forEach((card) => {
    card.dataset.userConnectionStale = String(stale);
    const status = $('[data-connection-status]', card);
    if (!status) return;
    const connected = card.dataset.userConnected === 'true';
    status.className = `connection-badge ${stale ? 'stale' : connected ? 'online' : 'offline'}`;
    $('span', status).textContent = stale ? 'Status delayed' : connected ? 'Connected' : 'Offline';
    status.disabled = stale || !connected;
    if (!stale && connected) status.dataset.viewTarget = 'live-sessions';
    else delete status.dataset.viewTarget;
  });
  if (bulkRoot) applyBulkFilters();
}

function setActiveSessionsStale(stale) {
  setUserConnectionStatusesStale(stale);
  $$('[data-active-session-list] .session-card').forEach((card) => {
    card.classList.toggle('session-stale', stale);
    const status = $('[data-session-state]', card);
    if (status) {
      status.textContent = stale
        ? 'Last known · live status delayed'
        : `Connected securely · ${card.dataset.sessionEncoding || 'OpenVPN'}`;
    }
    const terminate = $('[data-terminate]', card);
    if (terminate) {
      terminate.disabled = stale;
      terminate.title = stale
        ? 'Waiting for a fresh RouterOS session update before allowing termination.'
        : '';
    }
    const selection = $('[data-session-select]', card);
    if (selection) selection.disabled = stale;
  });
  updateSessionSelectionControls();
  renderSessionBulkReview();
}

function formatDuration(seconds) {
  let remaining = Math.max(0, Number(seconds) || 0);
  const days = Math.floor(remaining / 86400);
  remaining %= 86400;
  const hours = Math.floor(remaining / 3600);
  remaining %= 3600;
  const minutes = Math.floor(remaining / 60);
  const parts = [];
  if (days) parts.push(`${days}d`);
  if (hours || days) parts.push(`${hours}h`);
  if (minutes || hours || days) parts.push(`${minutes}m`);
  return parts.join(' ') || '<1m';
}

function applyConnectionSearch() {
  const query = ($('[data-connection-search]')?.value || '').trim().toLocaleLowerCase();
  const status = $('[data-connection-status-filter]')?.value || 'all';
  $$('[data-connection-row]').forEach((row) => {
    const matchesQuery = !query || (row.dataset.connectionSearch || '').includes(query);
    const matchesStatus = status === 'all'
      || (status === 'active' && row.dataset.historyLive === 'true')
      || (status === 'ended' && row.dataset.historyLive !== 'true');
    row.classList.toggle('is-filtered-out', !matchesQuery || !matchesStatus);
  });
}

function renderConnectionHistory(connections = []) {
  const history = $('[data-connection-history]');
  const body = $('.connection-history-table tbody', history || undefined);
  if (!history || !body) return;
  const viewport = $('.responsive-table', history);
  const scrollTop = viewport?.scrollTop || 0;
  const scrollLeft = viewport?.scrollLeft || 0;
  const now = Math.floor(Date.now() / 1000);
  const renderKey = JSON.stringify({
    minute: Math.floor(now / 60),
    rows: connections.map((item) => [
      item.id, item.connected_at, item.disconnected_at, item.last_seen_at,
      item.vpn_user, item.source_address, item.vpn_address, item.encoding,
      item.rx_bytes, item.tx_bytes,
    ]),
  });
  if (history.dataset.renderKey === renderKey) return;
  history.dataset.renderKey = renderKey;
  const rows = connections.map((item) => {
    const connectedAt = Number(item.connected_at) || 0;
    const disconnectedAt = Number(item.disconnected_at) || 0;
    const live = !disconnectedAt;
    const endedAt = disconnectedAt || Number(item.last_seen_at) || now;
    const username = String(item.vpn_user || '') || 'Unknown';
    const source = String(item.source_address || '') || '—';
    const vpnAddress = String(item.vpn_address || '') || '—';
    const encoding = String(item.encoding || '') || '—';
    const connectedText = formatObservationTime(connectedAt);
    const endText = live ? 'Connected now' : formatObservationTime(disconnectedAt);
    const searchText = `${username} ${source} ${vpnAddress} ${encoding} ${connectedText} ${endText}`.toLocaleLowerCase();
    const row = node('tr');
    row.dataset.connectionRow = '';
    row.dataset.routerSessionId = String(item.session_id || '');
    row.dataset.historyLive = String(!disconnectedAt);
    row.dataset.connectedAt = String(connectedAt);
    row.dataset.connectionSearch = searchText;
    const user = node('td');
    const action = node('span', 'history-action');
    action.append(node('i', live ? 'audit-icon live' : 'audit-icon'), node('strong', '', username));
    user.append(action);
    const times = node('td');
    times.append(node('time', '', connectedText), node('small', 'table-secondary', endText));
    const address = node('td');
    const pair = node('span', 'address-pair');
    pair.append(node('strong', '', source), node('small', '', `${vpnAddress} VPN`));
    address.append(pair);
    const traffic = node('td', '', formatBytes((Number(item.rx_bytes) || 0) + (Number(item.tx_bytes) || 0)));
    traffic.append(node('small', 'table-secondary', encoding));
    const status = node('td');
    status.append(node('span', `history-status${live ? ' connected' : ''}`, live ? 'Connected' : 'Ended'));
    row.append(user, times, node('td', '', formatDuration(endedAt - connectedAt)), address, traffic, status);
    return row;
  });
  if (rows.length) body.replaceChildren(...rows);
  else {
    const row = node('tr');
    const cell = node('td', 'table-empty', 'No connection history has been recorded yet.');
    cell.colSpan = 6;
    row.append(cell);
    body.replaceChildren(row);
  }
  if (viewport) {
    viewport.scrollTop = scrollTop;
    viewport.scrollLeft = scrollLeft;
  }
  history.dataset.openCount = String(connections.filter((item) => !item.disconnected_at).length);
  applyConnectionSearch();
}

function reconcileConnectionHistory(sessions = []) {
  const history = $('[data-connection-history]');
  if (!history) return;
  const activeIds = new Set(sessions.map((session) => String(session.id || '')).filter(Boolean));
  let openCount = 0;
  $$('[data-connection-row]', history).forEach((row) => {
    if (row.dataset.historyLive !== 'true') return;
    const sessionId = row.dataset.routerSessionId;
    if (sessionId && activeIds.has(sessionId)) {
      openCount += 1;
      return;
    }
    if (!sessionId) return;
    row.dataset.historyLive = 'false';
    $('.history-action .audit-icon', row)?.classList.remove('live');
    const endTime = $('td:nth-child(2) small', row);
    if (endTime) endTime.textContent = 'Ended · syncing history';
    const status = $('.history-status', row);
    if (status) {
      status.classList.remove('connected');
      status.textContent = 'Ended';
    }
  });
  history.dataset.openCount = String(openCount);
  applyConnectionSearch();
}

function renderAlerts(alerts = []) {
  const panel = $('[data-alert-panel]');
  const list = $('[data-alert-list]');
  if (!panel || !list) return;
  const canManage = panel.dataset.canManageAlerts === 'true';
  const renderKey = JSON.stringify({
    canManage,
    alerts: alerts.map((alert) => [
      alert.id, alert.severity, alert.title, alert.details, alert.created_at,
      alert.last_seen_at, alert.occurrence_count,
    ]),
  });
  if (panel.dataset.renderKey === renderKey) return;
  panel.dataset.renderKey = renderKey;
  panel.hidden = alerts.length === 0;
  const count = $('[data-alert-count]', panel);
  if (count) count.textContent = `${alerts.length} open`;
  if (!alerts.length) {
    list.replaceChildren(node('li', 'alert-empty', 'No active alerts. Automated checks will appear here when action is needed.'));
    return;
  }
  list.replaceChildren(...alerts.map((alert) => {
    const item = node('li', `alert-item ${String(alert.severity || 'info')}`);
    item.dataset.alertId = String(alert.id || '');
    const copy = node('div');
    copy.append(node('strong', '', String(alert.title || 'VPN alert')), node('small', '', String(alert.details || '')));
    const occurrenceCount = Math.max(1, Number(alert.occurrence_count) || 1);
    if (occurrenceCount > 1) {
      copy.append(node('small', 'alert-meta', `Seen ${occurrenceCount} times`));
    }
    const lastSeen = Number(alert.last_seen_at) || Number(alert.created_at) || 0;
    const firstSeenLabel = formatObservationTime(alert.created_at);
    const time = node('time', '', formatObservationTime(lastSeen));
    time.dateTime = new Date(lastSeen * 1000).toISOString();
    time.title = `First seen ${firstSeenLabel}`;
    time.setAttribute('aria-label', `Last seen ${formatObservationTime(lastSeen)}, first seen ${firstSeenLabel}`);
    item.append(node('i'), copy, time);
    if (canManage) {
      const acknowledge = node('button', 'table-action', 'Acknowledge');
      acknowledge.type = 'button';
      acknowledge.dataset.alertAck = String(alert.id || '');
      item.append(acknowledge);
    } else item.append(node('span', 'muted-label', 'Read-only'));
    return item;
  }));
}

function rememberOperatorViewState() {
  const historyViewport = $('.history-panel .responsive-table');
  const workspaceViewport = $('.workspace-content');
  const state = {
    version: 1,
    userSearch: $('[data-user-search]')?.value || '',
    userStatus: $('[data-bulk-status]')?.value || 'all',
    userTag: $('[data-bulk-tag]')?.value || '',
    selectedUserIds: selectedBulkUsers(),
    connectionSearch: $('[data-connection-search]')?.value || '',
    connectionStatus: $('[data-connection-status-filter]')?.value || 'all',
    scrollX: window.scrollX,
    scrollY: window.scrollY,
    workspaceScrollTop: workspaceViewport?.scrollTop || 0,
    workspaceScrollLeft: workspaceViewport?.scrollLeft || 0,
    historyScrollTop: historyViewport?.scrollTop || 0,
    historyScrollLeft: historyViewport?.scrollLeft || 0,
  };
  try {
    sessionStorage.setItem(LIVE_VIEW_STATE_KEY, JSON.stringify(state));
  } catch (_) {
    // Storage can be disabled by the browser; the live update still proceeds.
  }
}

function restoreOperatorViewState() {
  let state;
  try {
    state = JSON.parse(sessionStorage.getItem(LIVE_VIEW_STATE_KEY) || 'null');
    sessionStorage.removeItem(LIVE_VIEW_STATE_KEY);
  } catch (_) {
    return;
  }
  if (!state || state.version !== 1) return;

  const setInput = (selector, value, maxLength) => {
    const control = $(selector);
    if (control && typeof value === 'string') control.value = value.slice(0, maxLength);
  };
  setInput('[data-user-search]', state.userSearch, 256);
  setInput('[data-bulk-status]', state.userStatus, 32);
  setInput('[data-bulk-tag]', state.userTag, 64);
  setInput('[data-connection-search]', state.connectionSearch, 256);
  setInput('[data-connection-status-filter]', state.connectionStatus, 32);

  const availableIds = new Set($$('[data-user-select]')
    .map((input) => input.closest('.user-card')?.dataset.userId)
    .filter(Boolean));
  const selectedIds = new Set((Array.isArray(state.selectedUserIds) ? state.selectedUserIds : [])
    .filter((id) => typeof id === 'string' && availableIds.has(id))
    .slice(0, 500));
  $$('[data-user-select]').forEach((input) => {
    input.checked = selectedIds.has(input.closest('.user-card')?.dataset.userId);
  });

  if (bulkRoot) applyBulkFilters();
  applyConnectionSearch();
  requestAnimationFrame(() => {
    window.scrollTo(
      Math.max(0, Math.min(100000, Number(state.scrollX) || 0)),
      Math.max(0, Math.min(100000, Number(state.scrollY) || 0)),
    );
    const workspaceViewport = $('.workspace-content');
    if (workspaceViewport) {
      workspaceViewport.scrollTop = Math.max(0, Math.min(100000, Number(state.workspaceScrollTop) || 0));
      workspaceViewport.scrollLeft = Math.max(0, Math.min(100000, Number(state.workspaceScrollLeft) || 0));
    }
    const historyViewport = $('.history-panel .responsive-table');
    if (historyViewport) {
      historyViewport.scrollTop = Math.max(0, Math.min(100000, Number(state.historyScrollTop) || 0));
      historyViewport.scrollLeft = Math.max(0, Math.min(100000, Number(state.historyScrollLeft) || 0));
    }
  });
}

function scheduleAutomaticPageSync() {
  pageSyncPending = true;
  // RouterOS exposes a new user before certificate issuance and the profile
  // download finish. A reload here would abort that still-running mutation.
  // Preserve every open review/QR dialog and keep status updates flowing.
  if (pageReloadScheduled || $('dialog[open], form[aria-busy="true"]')) return;
  pageReloadScheduled = true;
  setTimeout(() => {
    pageReloadScheduled = false;
    if ($('dialog[open], form[aria-busy="true"]')) return;
    rememberOperatorViewState();
    location.reload();
  }, 0);
}

document.addEventListener('close', (event) => {
  if (event.target.matches?.('dialog') && pageSyncPending) scheduleAutomaticPageSync();
}, true);

function updateDashboard(payload, liveVersionAtRequest = liveSnapshotVersion) {
  // Only the rendered user cards participate in this comparison. Other views
  // also contain action controls with data-user-id (profile actions, template
  // checkboxes, and device controls) but those elements do not carry a user
  // name. Including them made every live status response look like a user-list
  // change and scheduled a full location.reload(), which destroyed the active
  // graph canvases and made the Connections view blink continuously.
  const cards = $$('.user-card[data-user-id][data-user-name]');
  const incomingNames = payload.users.map((user) => user.name).sort();
  const currentNames = cards.map((card) => card.dataset.userName).sort();
  if (incomingNames.join('|') !== currentNames.join('|')) {
    // Apply changed action menus after the current workflow closes. The
    // existing cards, counters, sessions and graphs still update below.
    scheduleAutomaticPageSync();
  }

  // A poll can have been in flight when a newer SSE/Socket.IO snapshot arrived.
  // Do not let that older response revert session cards, totals, or user filters.
  const sessions = preserveIncompleteSessionCounters(
    liveSnapshotVersion > liveVersionAtRequest && latestLiveSessions
      ? latestLiveSessions
      : payload.sessions,
  );
  const timestamp = Date.now();
  cards.forEach((card) => {
    const user = payload.users.find((item) => item.name === card.dataset.userName);
    if (!user) return;
    card.dataset.userDisabled = String(Boolean(user.disabled));
    card.dataset.userComment = user.comment || 'No description';
    card.dataset.userEmail = user.email || 'Email not assigned';
    card.dataset.userMaxSessions = String(user.controls?.max_sessions || 5);
    $('.identity-email', card).textContent = user.email || 'Email not assigned';
    const account = $('[data-account-status]', card);
    account.textContent = user.disabled ? 'Disabled' : 'Enabled';
    account.className = `account-badge ${user.disabled ? 'disabled' : 'enabled'}`;
  });
  syncUserConnectionStatuses(sessions);
  syncActiveSessions(sessions, timestamp);
  renderObservability(payload);

  $$('[data-user-total]').forEach((item) => { item.textContent = payload.users.length; });
  $$('[data-session-total]').forEach((item) => { item.textContent = sessions.length; });
  $$('[data-nav-session-count]').forEach((item) => { item.textContent = sessions.length; });
  const activeUsers = new Set(sessions.map((session) => session.name)).size;
  $('[data-active-users]').textContent = `${activeUsers} connected user${activeUsers === 1 ? '' : 's'}`;
  const rx = sessions.reduce((total, item) => total + (Number(item.rx_bytes) || 0), 0);
  const tx = sessions.reduce((total, item) => total + (Number(item.tx_bytes) || 0), 0);
  $('[data-traffic-total]').textContent = `↓ ${formatBytes(rx)} · ↑ ${formatBytes(tx)}`;
  if (payload.router) {
    const percentUsed = (free, total) => {
      const totalValue = Number(total) || 0;
      if (!totalValue) return 0;
      return Math.max(0, Math.min(100, Math.round(((totalValue - (Number(free) || 0)) / totalValue) * 100)));
    };
    const cpu = Math.max(0, Math.min(100, Number(payload.router['cpu-load']) || 0));
    const memory = percentUsed(payload.router['free-memory'], payload.router['total-memory']);
    const storage = percentUsed(payload.router['free-hdd-space'], payload.router['total-hdd-space']);
    $('[data-router-cpu]').textContent = `${cpu}%`;
    $('[data-router-cpu-progress]').value = cpu;
    $('[data-router-memory]').textContent = `${memory}%`;
    $('[data-router-memory-progress]').value = memory;
    $('[data-router-storage]').textContent = `${storage}%`;
    $('[data-router-storage-progress]').value = storage;
    $('[data-router-uptime]').textContent = formatRouterUptime(payload.router.uptime);
  }
  const history = $('[data-connection-history]');
  if (history && Array.isArray(payload.connections)) {
    renderConnectionHistory(payload.connections);
  }
  if (Array.isArray(payload.alerts)) {
    renderAlerts(payload.alerts);
  }
  const activeSessionIds = new Set(payload.sessions.map((session) => session.id));
  [...counters.keys()].forEach((id) => { if (!activeSessionIds.has(id)) counters.delete(id); });
  [...histories.keys()].forEach((id) => { if (!activeSessionIds.has(id)) histories.delete(id); });
  updateTelemetryIndicator(payload.telemetry);
  setActiveSessionsStale(false);
}

function socketIoHealthIsFresh() {
  return realtimeTransport === 'socketio'
    && socketIoHealth?.state === 'healthy'
    && socketIoHealth.stream_connected === true
    && Date.now() - socketIoHealth.receivedAt <= 15_000;
}

function updateTelemetryIndicator(status) {
  if (status) latestTelemetryStatus = status;
  const effective = socketIoHealthIsFresh()
    ? socketIoHealth
    : latestTelemetryStatus;
  const state = String(effective.state || 'healthy');
  // Use the browser's selected transport. A REST poll that began before a
  // degraded-socket handoff may still report the server's preferred transport
  // and must not relabel an active SSE fallback as Socket.IO.
  const transport = String(realtimeTransport || status.transport || 'sse').toUpperCase();
  const age = Number(effective.event_age_seconds);
  const streamConnected = effective.stream_connected === true;
  // This is browser receive-time age, not a RouterOS measurement timestamp.
  const liveUpdateAgeMs = lastLiveSnapshotAt
    ? Math.max(0, Date.now() - lastLiveSnapshotAt)
    : null;
  const socketHealthIsFresh = socketIoHealthIsFresh();
  const stale = state === 'stale' || state === 'error'
    || (liveUpdateAgeMs !== null && liveUpdateAgeMs > LIVE_SNAPSHOT_FRESHNESS_MS && !socketHealthIsFresh)
    || (!streamConnected && Number.isFinite(age) && age > LIVE_SNAPSHOT_FRESHNESS_MS / 1000);
  const reconnecting = realtimeConnectionState === 'reconnecting';
  const pending = reconnecting || realtimeConnectionState === 'connecting' || state === 'pending';
  const ageSeconds = liveUpdateAgeMs === null ? null : Math.floor(liveUpdateAgeMs / 1000);
  const ageLabel = ageSeconds === null ? '' : `· ${ageSeconds}s`;
  $$('[data-live-indicator]').forEach((indicator) => {
    indicator.classList.toggle('stale', stale);
    indicator.classList.toggle('pending', pending);
    indicator.classList.toggle('reconnecting', reconnecting);
    const label = $('[data-live-label]', indicator) || $('span', indicator);
    const ageElement = $('[data-live-age]', indicator);
    if (!label) return;
    let labelText;
    if (state === 'error') labelText = 'Telemetry unavailable';
    else if (reconnecting) labelText = `Reconnecting · ${transport}`;
    else if (stale) labelText = lastLiveSnapshotAt ? `Stale · ${transport}` : 'Connection data delayed';
    else if (pending) labelText = `Connecting · ${transport}`;
    else labelText = `Live · ${transport}`;
    if (label.textContent !== labelText) label.textContent = labelText;
    if (ageElement && ageElement.textContent !== ageLabel) ageElement.textContent = ageLabel;
    const accessibleLabel = ageSeconds === null
      ? labelText
      : `${labelText}; last live update received by this dashboard ${ageSeconds} seconds ago`;
    if (indicator.getAttribute('aria-label') !== accessibleLabel) {
      indicator.setAttribute('aria-label', accessibleLabel);
    }
    const title = ageSeconds === null
      ? labelText
      : `${labelText} · last live update received by this dashboard ${ageSeconds} seconds ago`;
    if (indicator.title !== title) indicator.title = title;
  });
}

function updateLiveSnapshot(payload) {
  if (!payload || !Array.isArray(payload.sessions)) return;
  // PPP active/listen records describe the session but do not reliably carry
  // interface traffic counters. Keep the last authoritative REST counters for
  // the same session until a complete counter observation arrives. Treating
  // omitted counters as a real zero makes totals flash and the next rate spike.
  const sessions = preserveIncompleteSessionCounters(payload.sessions);
  // Use the browser's receive time for every live source.  The SSE endpoint
  // exposes whole-second server timestamps while Socket.IO frames use router
  // timestamps; mixing either with Date.now() makes a normal counter delta
  // appear to have happened in a few milliseconds.
  const timestamp = Date.now();
  lastLiveSnapshotAt = timestamp;
  realtimeConnectionState = 'connected';
  latestLiveSessions = sessions;
  liveSnapshotVersion += 1;
  reconcileConnectionHistory(sessions);
  syncUserConnectionStatuses(sessions);
  syncActiveSessions(sessions, timestamp);
  reconcileTerminationAttempt(sessions);
  setActiveSessionsStale(false);
  $$('[data-session-total]').forEach((item) => { item.textContent = sessions.length; });
  $$('[data-nav-session-count]').forEach((item) => { item.textContent = sessions.length; });
  const activeUsers = new Set(sessions.map((session) => session.name)).size;
  const activeLabel = $('[data-active-users]');
  if (activeLabel) activeLabel.textContent = `${activeUsers} connected user${activeUsers === 1 ? '' : 's'}`;
  const rx = sessions.reduce((total, item) => total + (Number(item.rx_bytes) || 0), 0);
  const tx = sessions.reduce((total, item) => total + (Number(item.tx_bytes) || 0), 0);
  const traffic = $('[data-traffic-total]');
  if (traffic) traffic.textContent = `↓ ${formatBytes(rx)} · ↑ ${formatBytes(tx)}`;
  updateTelemetryIndicator({ state: 'healthy', transport: realtimeTransport });
}

function reconcileTerminationAttempt(sessions) {
  const attempt = terminationAttempt;
  if (!attempt || attempt.observedInactive) return;
  const stillActive = sessions.some((session) => String(session.id || '') === attempt.sessionId);
  if (stillActive) return;

  attempt.observedInactive = true;
  const dialog = getDialog('terminate-dialog');
  const form = $('#terminate-form');
  if (!dialog?.open || !form) return;

  setBusy(form, true);
  form.elements.review_token.value = '';
  setStatus(form, 'Live telemetry confirms this session is no longer active.');
  toast('VPN session is no longer active.');
  setTimeout(() => { if (dialog.open) dialog.close(); }, 450);
}

function scheduleRealtimeReconnect() {
  if (realtimeReconnectTimer || document.hidden) return;
  realtimeReconnectTimer = setTimeout(() => {
    realtimeReconnectTimer = null;
    connectRealtime();
  }, 3000);
}

function connectRealtime() {
  if (document.hidden || realtimeSource || socketIoSource) return;
  realtimeConnectionState = realtimeConnectionState === 'reconnecting' || lastLiveSnapshotAt
    ? 'reconnecting'
    : 'connecting';
  updateTelemetryIndicator({
    state: realtimeConnectionState === 'reconnecting' ? 'reconnecting' : 'pending',
    transport: realtimeTransport,
  });
  if (realtimeTransport === 'socketio' && connectSocketIO()) return;
  if (!window.EventSource) {
    realtimeConnectionState = 'error';
    updateTelemetryIndicator({ state: 'error', transport: realtimeTransport });
    return;
  }
  realtimeSource = new EventSource('/api/events', { withCredentials: true });
  realtimeSource.addEventListener('status', (event) => {
    try { updateLiveSnapshot(JSON.parse(event.data)); } catch (_) { /* ignore malformed telemetry */ }
  });
  realtimeSource.onerror = () => {
    realtimeSource?.close();
    realtimeSource = null;
    realtimeConnectionState = 'reconnecting';
    updateTelemetryIndicator({ state: 'reconnecting', transport: realtimeTransport });
    scheduleRealtimeReconnect();
  };
}

async function pollStatus({ queueIfInFlight = false } = {}) {
  if (document.hidden) return;
  if (pollingInFlight) {
    if (queueIfInFlight) statusPollQueued = true;
    return;
  }
  pollingInFlight = true;
  const liveVersionAtRequest = liveSnapshotVersion;
  try {
    const response = await resultOrError(await api('/api/status'));
    const payload = await response.json();
    updateDashboard(payload, liveVersionAtRequest);
    pollingFailures = 0;
    // The status endpoint refreshes the full dashboard snapshot; the live
    // indicator itself is governed by telemetry freshness, not by this poll.
    if (lastLiveSnapshotAt && Date.now() - lastLiveSnapshotAt <= LIVE_SNAPSHOT_FRESHNESS_MS) {
      updateTelemetryIndicator({ state: 'healthy', transport: realtimeTransport });
    }
  } catch (error) {
    console.error('Live status refresh failed:', error);
    pollingFailures += 1;
    const streamIsFresh = lastLiveSnapshotAt
      && Date.now() - lastLiveSnapshotAt <= LIVE_SNAPSHOT_FRESHNESS_MS;
    const socketHealthIsFresh = socketIoHealthIsFresh();
    if (!streamIsFresh) setActiveSessionsStale(true);
    if (streamIsFresh || socketHealthIsFresh) {
      // A failed status poll must not overwrite a recent event or a healthy
      // authenticated Socket.IO stream during a quiet period.
      updateTelemetryIndicator({ state: 'healthy', transport: realtimeTransport });
    } else {
      updateTelemetryIndicator({ state: 'stale', transport: realtimeTransport });
    }
    if (pollingFailures === 2) {
      toast(
        streamIsFresh
          ? 'The full status snapshot is delayed; live connection updates are still arriving. Retrying automatically.'
          : socketHealthIsFresh
            ? 'The full status snapshot is delayed; the live telemetry stream remains connected. Retrying automatically.'
          : 'Live RouterOS data is temporarily unavailable. Retrying automatically.',
        'error',
      );
    }
  } finally {
    pollingInFlight = false;
    if (statusPollQueued) {
      statusPollQueued = false;
      if (!document.hidden) void pollStatus();
    }
  }
}

function seedCounters() {
  const timestamp = Date.now();
  $$('.session-card').forEach((card) => counters.set(card.dataset.sessionId, {
    rx: Number(card.dataset.rx) || 0,
    tx: Number(card.dataset.tx) || 0,
    rxPackets: Number(card.dataset.rxPackets) || 0,
    txPackets: Number(card.dataset.txPackets) || 0,
    timestamp,
  }));
  $$('.session-card').forEach((card) => updateGraphs(card, { rxBytes: 0, txBytes: 0, rxPackets: 0, txPackets: 0 }));
}

const viewIds = new Set(['overview', 'vpn-users', 'live-sessions', 'admin-sessions', 'profile-security', 'policy-templates', 'service-health', 'connection-doctor', 'audit-log', 'setup-planner']);
let certificateSettingsInFlight = false;

function certificateSettingLabel(value, enabledLabel = 'Enabled', disabledLabel = 'Disabled') {
  if (value === true) return enabledLabel;
  if (value === false) return disabledLabel;
  return 'Unknown';
}

function renderCertificateSettings(payload) {
  const panel = $('[data-crl-settings]');
  if (!panel) return;
  const storeLabels = { system: 'System', ram: 'RAM (volatile)', unknown: 'Unknown' };
  $('[data-crl-download]', panel).textContent = certificateSettingLabel(payload.crl_download);
  $('[data-crl-use]', panel).textContent = certificateSettingLabel(payload.crl_use);
  $('[data-crl-store]', panel).textContent = storeLabels[payload.crl_store] || 'Unknown';
  $('[data-downloaded-ca-crl]', panel).textContent = certificateSettingLabel(payload.downloaded_ovpn_ca_crl_current, 'Present and current', 'Not observed');
  $('[data-router-hosted-crl]', panel).textContent = certificateSettingLabel(payload.router_hosted_ovpn_ca_crl, 'Configured', 'Not configured');
  const observedAt = Number(payload.observed_at);
  const timestamp = Number.isFinite(observedAt) && observedAt > 0
    ? new Date(observedAt * 1000).toLocaleTimeString()
    : 'time unknown';
  $('[data-crl-settings-state]', panel).textContent = `Observed ${timestamp} · automatic refresh`;
}

async function refreshCertificateSettings() {
  const panel = $('[data-crl-settings]');
  if (!panel || panel.closest('[hidden]') || document.hidden || certificateSettingsInFlight) return;
  certificateSettingsInFlight = true;
  try {
    const response = await resultOrError(await api('/api/certificate-settings'));
    const payload = await response.json();
    if (payload.status !== 'observed') throw new Error('Certificate settings unavailable');
    renderCertificateSettings(payload);
  } catch (_) {
    const state = $('[data-crl-settings-state]', panel);
    if (state) state.textContent = 'Unavailable · retrying automatically';
    ['[data-crl-download]', '[data-crl-use]', '[data-crl-store]', '[data-downloaded-ca-crl]', '[data-router-hosted-crl]']
      .forEach((selector) => { const field = $(selector, panel); if (field) field.textContent = 'Unknown'; });
  } finally {
    certificateSettingsInFlight = false;
  }
}

function healthLabel(status) {
  return ({ healthy: 'Operational', warning: 'Attention needed', unavailable: 'Unavailable' }[status] || 'Unavailable');
}

const connectionDoctorDestinations = new Map([
  ['router', { view: 'service-health', label: 'Service health' }],
  ['server', { view: 'service-health', label: 'Service health' }],
  ['account', { view: 'vpn-users', label: 'VPN users' }],
  ['session', { view: 'live-sessions', label: 'Connections' }],
  ['routes', { view: 'profile-security', label: 'Device Profiles' }],
  ['compatibility', { view: 'service-health', label: 'Service health' }],
  ['client-path', { view: 'profile-security', label: 'Device Profiles' }],
]);

function renderConnectionDoctor(payload) {
  const results = $('[data-doctor-results]');
  const status = $('[data-doctor-status]');
  if (!results || !status) return;
  const checks = Array.isArray(payload.checks) ? payload.checks : [];
  const labels = { router: 'RouterOS reachability', server: 'OpenVPN server', account: 'VPN account', session: 'Active session', routes: 'Server route settings', compatibility: 'Version compatibility', 'client-path': 'Client DNS and route' };
  results.replaceChildren(...checks.map((check) => {
    const effectiveStatus = check.freshness === 'stale' ? 'stale' : check.status || 'unknown';
    const item = node('article', `doctor-check ${effectiveStatus}`);
    item.append(node('strong', '', labels[check.id] || 'Diagnostic check'));
    item.append(node('span', '', `${String(effectiveStatus).toUpperCase()} · ${String(check.confidence || 'none')} confidence`));
    item.append(node('p', '', check.message || 'No diagnostic detail is available.'));
    item.append(node('small', '', `Source: ${check.source || 'unknown'} · ${formatObservationTime(check.checked_at)} · ${check.freshness || 'unknown'} (${Number(check.age_seconds) || 0}s old)`));
    item.append(node('small', '', `Safe next step: ${check.next_step || 'Review the related RouterOS state.'}`));
    const destination = connectionDoctorDestinations.get(check.id);
    if (destination) {
      const link = node('a', 'doctor-destination-link', `Open ${destination.label}`);
      link.href = `#${destination.view}`;
      link.dataset.viewTarget = destination.view;
      link.dataset.doctorDestination = '';
      item.append(link);
    }
    return item;
  }));
  status.textContent = `Read-only check ${payload.overall || 'unknown'} · ${Number(payload.freshness_seconds) || 0} seconds old. No router settings were changed.`;
}

function renderExposureDoctor(payload) {
  const results = $('[data-exposure-doctor-results]');
  const status = $('[data-exposure-doctor-status]');
  if (!results || !status) return;
  const labels = {
    account: 'Signed-in account',
    'account-source': 'Account source restriction',
    'group-policies': 'Group policy visibility',
    'feature-access': 'RouterOS feature access',
    'high-impact-policies': 'High-impact permissions',
    'management-services': 'Management services',
    'firewall-boundary': 'Firewall boundary',
  };
  results.replaceChildren(...(Array.isArray(payload.checks) ? payload.checks : []).map((check) => {
    const effectiveStatus = check.status || 'unknown';
    const item = node('article', `doctor-check ${effectiveStatus}`);
    const serviceLabels = {
      'service-www': 'REST over HTTP', 'service-www-ssl': 'REST over HTTPS',
      'service-api': 'RouterOS API', 'service-api-ssl': 'RouterOS API over TLS',
      'service-telnet': 'Telnet', 'service-ftp': 'FTP', 'service-ssh': 'SSH', 'service-winbox': 'WinBox',
    };
    item.append(node('strong', '', labels[check.id] || serviceLabels[check.id] || 'Management access check'));
    item.append(node('span', '', effectiveStatus.toUpperCase()));
    item.append(node('p', '', check.message || 'No diagnostic detail is available.'));
    item.append(node('small', '', `Safe next step: ${check.next_step || 'Review the related RouterOS state in WinBox.'}`));
    return item;
  }));
  status.textContent = `Read-only assessment ${payload.overall || 'unknown'} · ${formatObservationTime(payload.checked_at)}. No RouterOS configuration was changed.`;
}

const exposureDoctorButton = $('[data-exposure-doctor]');
exposureDoctorButton?.addEventListener('click', async () => {
  exposureDoctorButton.disabled = true;
  $('[data-exposure-doctor-status]').textContent = 'Checking signed-in account and management services…';
  try {
    const response = await resultOrError(await api('/api/security/exposure-doctor', { method: 'POST', body: {} }));
    renderExposureDoctor(await response.json());
  } catch (error) {
    $('[data-exposure-doctor-status]').textContent = error.message || 'The access check could not be completed.';
    $('[data-exposure-doctor-results]').replaceChildren();
  } finally {
    exposureDoctorButton.disabled = false;
  }
});

const doctorForm = $('[data-connection-doctor-form]');
doctorForm?.addEventListener('submit', async (event) => {
  event.preventDefault();
  const submit = $('button[type="submit"]', doctorForm);
  submit.disabled = true;
  $('[data-doctor-status]').textContent = 'Checking RouterOS read-only sources…';
  try {
    const response = await resultOrError(await api('/api/connection-doctor', {
      method: 'POST',
      body: { username: String(new FormData(doctorForm).get('username') || '').trim() },
    }));
    renderConnectionDoctor(await response.json());
  } catch (error) {
    $('[data-doctor-status]').textContent = error.message || 'The connection check could not be completed.';
    $('[data-doctor-results]').replaceChildren();
  } finally {
    submit.disabled = false;
  }
});

function renderServiceHealth(payload) {
  const list = $('[data-service-health-list]');
  if (!list) return;
  const checks = Array.isArray(payload.checks) ? payload.checks : [];
  list.replaceChildren(...checks.map((check) => {
    const row = node('article', `service-health-check ${check.status || 'unavailable'}`);
    row.append(node('span', 'health-check-led'));
    const copy = node('div');
    copy.append(node('strong', '', check.name || 'Health check'), node('small', '', check.impact || 'No detail available.'));
    const next = node('p');
    next.append(node('b', '', 'Safe next step: '), document.createTextNode(check.remediation || 'No action needed.'));
    copy.append(next);
    row.append(copy);
    return row;
  }));
  if (!checks.length) list.append(node('div', 'empty', 'No health data is available yet.'));
  $('[data-service-health-overall]').textContent = healthLabel(payload.overall);
  $('[data-service-health-checked]').textContent = `${checks.length} checks completed just now`;
  ['healthy', 'warning', 'unavailable'].forEach((status) => {
    const counter = $(`[data-service-health-count="${status}"]`);
    if (counter) counter.textContent = checks.filter((check) => check.status === status).length;
  });
}

function markServiceHealthUnavailable() {
  const list = $('[data-service-health-list]');
  if (list) {
    let rows = [...list.querySelectorAll('.service-health-check')];
    if (!rows.length) {
      renderServiceHealth({
        overall: 'unavailable',
        checks: [{
          name: 'Latest health check',
          status: 'unavailable',
          impact: 'Current service health could not be verified.',
          remediation: 'Retry when the dashboard connection is available.',
        }],
      });
      rows = [...list.querySelectorAll('.service-health-check')];
    }
    rows.forEach((row) => {
      row.classList.remove('healthy', 'warning');
      row.classList.add('unavailable');
      const impact = row.querySelector('small');
      if (impact) impact.textContent = 'Not verified on the latest refresh; previous result is stale.';
      const next = row.querySelector('p');
      if (next) next.textContent = 'Previous results are stale and must not be treated as current.';
    });
    const unavailable = rows.length;
    ['healthy', 'warning', 'unavailable'].forEach((status) => {
      const counter = $(`[data-service-health-count="${status}"]`);
      if (counter) counter.textContent = status === 'unavailable' ? String(unavailable) : '0';
    });
  }
  const overall = $('[data-service-health-overall]');
  if (overall) overall.textContent = 'Unavailable';
  const checked = $('[data-service-health-checked]');
  if (checked) checked.textContent = 'Latest refresh failed · previous results are stale';
}

function formatObservationTime(value) {
  const timestamp = Number(value) * 1000;
  if (!Number.isFinite(timestamp) || timestamp <= 0) return '—';
  return new Date(timestamp).toLocaleString(undefined, {
    day: '2-digit', month: 'short', year: 'numeric', hour: '2-digit', minute: '2-digit',
  });
}

function renderObservability(payload) {
  const model = payload?.observability;
  if (!model) return;
  const current = model.current || {};
  const rollback = model.rollback || {};
  const currentVersion = $('[data-observability-current]');
  const currentRevision = $('[data-observability-revision]');
  const previous = $('[data-observability-previous]');
  if (currentVersion) currentVersion.textContent = current.version || 'unknown';
  if (currentRevision) currentRevision.textContent = current.revision || 'unknown';
  if (previous) previous.textContent = rollback.version || 'Not recorded';
  const rollbackState = $('[data-rollback-state]');
  if (rollbackState) {
    rollbackState.textContent = rollback.available ? 'Ready' : 'Not yet available';
    rollbackState.className = `posture-badge ${rollback.available ? 'healthy' : 'warning'}`;
  }
  const deploymentBody = $('[data-deployment-history]');
  const deployments = Array.isArray(model.deployments) ? model.deployments : [];
  if (deploymentBody) {
    const renderKey = JSON.stringify(deployments.map((event) => [
      event.created_at, event.status, event.version, event.revision, event.channel,
    ]));
    if (deploymentBody.dataset.renderKey !== renderKey) {
      deploymentBody.dataset.renderKey = renderKey;
      deploymentBody.replaceChildren(...(deployments.length ? deployments.map((event) => {
      const row = node('tr');
      const when = node('td');
      when.append(node('time', '', formatObservationTime(event.created_at)));
      const state = node('td');
      state.append(node('span', `history-status ${event.status || 'unknown'}`, String(event.status || 'unknown').replace(/\b\w/g, (letter) => letter.toUpperCase())));
      const release = node('td');
      const version = node('strong', '', event.version || 'unknown');
      const revision = String(event.revision || 'unknown');
      release.append(version, node('small', 'table-secondary mono-value', revision.length > 16 ? `${revision.slice(0, 12)}…` : revision));
      row.append(when, state, release, node('td', '', event.channel || 'runtime'));
      return row;
      }) : [(() => { const row = node('tr'); const cell = node('td', 'table-empty', 'No runtime release observations yet.'); cell.setAttribute('colspan', '4'); row.append(cell); return row; })()]));
    }
  }
  const count = $('[data-deployment-count]');
  if (count) count.textContent = `${deployments.length} recorded`;
  const timeline = $('[data-health-timeline]');
  const snapshots = Array.isArray(model.health_timeline) ? model.health_timeline : [];
  if (timeline) {
    const renderKey = JSON.stringify(snapshots.map((snapshot) => [
      snapshot.created_at, snapshot.overall, snapshot.healthy_count,
      snapshot.warning_count, snapshot.unavailable_count,
    ]));
    if (timeline.dataset.renderKey !== renderKey) {
      timeline.dataset.renderKey = renderKey;
      timeline.replaceChildren(...(snapshots.length ? snapshots.map((snapshot) => {
      const item = node('li', `health-timeline-item ${snapshot.overall || 'unavailable'}`);
      item.append(node('i'), node('time', '', formatObservationTime(snapshot.created_at)), node('strong', '', String(snapshot.overall || 'unavailable').replace(/\b\w/g, (letter) => letter.toUpperCase())), node('span', '', `${Number(snapshot.healthy_count) || 0} healthy · ${Number(snapshot.warning_count) || 0} review · ${Number(snapshot.unavailable_count) || 0} unavailable`));
      return item;
      }) : [node('li', 'timeline-empty', 'No health observations yet. Refresh checks to start the timeline.')]));
    }
  }
  const operationBody = $('[data-operations-timeline]');
  const operations = Array.isArray(model.operations_timeline?.events) ? model.operations_timeline.events : [];
  if (operationBody) {
    const operationDomIds = new Map(operations.map((event, index) => [String(event.id || ''), `operation-event-${index}`]));
    const operationById = new Map(operations.map((event) => [String(event.id || ''), event]));
    const relationLabels = {
      'delivery-of': 'Delivery status',
      'delivery-status': 'Audit change',
      'same-account-near-time': 'Same-account context',
      'nearby-context': 'Nearby health or deployment context',
    };
    const renderKey = JSON.stringify(operations.map((event) => [
      event.id, event.occurred_at, event.source, event.type, event.actor,
      event.target, event.outcome, event.severity, event.summary, event.age_seconds, event.clock_skew_seconds,
      event.relationship_summary, event.related_events,
    ]));
    if (operationBody.dataset.renderKey !== renderKey) {
      const focusedTimelineRow = document.activeElement?.closest?.('[data-operation-row]');
      const rowFocusKey = (row) => row ? [
        row.dataset.operationType || '',
        row.dataset.operationCreated || '',
        row.dataset.operationSearch || '',
      ].join('\u001f') : '';
      const focusedTimelineRowKey = rowFocusKey(focusedTimelineRow);
      const focusedTimelineRowIndex = focusedTimelineRow
        ? Array.from(operationBody.querySelectorAll('[data-operation-row]')).indexOf(focusedTimelineRow)
        : -1;
      const focusedRelatedLink = document.activeElement?.closest?.('[data-operation-related-link]');
      const focusedRelatedLabel = focusedRelatedLink?.getAttribute('aria-label') || '';
      const focusedRelatedSourceKey = rowFocusKey(focusedRelatedLink?.closest?.('[data-operation-row]'));
      operationBody.dataset.renderKey = renderKey;
      operationBody.replaceChildren(...(operations.length ? operations.map((event, index) => {
        const row = node('tr');
        row.id = operationDomIds.get(String(event.id || '')) || `operation-event-${index}`;
        row.tabIndex = -1;
        row.dataset.operationRow = '';
        row.dataset.operationType = String(event.type || 'other');
        row.dataset.operationOutcome = String(event.outcome || 'unknown');
        row.dataset.operationSeverity = String(event.severity || 'info');
        row.dataset.operationCreated = String(Number(event.occurred_at) || 0);
        row.dataset.operationSearch = [event.source, event.type, event.actor, event.target, event.outcome, event.summary, event.relationship_summary]
          .map((value) => String(value || '')).join(' ').toLocaleLowerCase();
        const when = node('td');
        when.append(node('time', '', formatObservationTime(event.occurred_at)));
        const clockSkew = Math.max(0, Number(event.clock_skew_seconds) || 0);
        when.append(node('small', 'table-secondary', clockSkew > 0
          ? `Timestamp ${clockSkew}s in the future · check clock`
          : `${Math.max(0, Number(event.age_seconds) || 0)}s ago`));
        const description = node('td');
        description.append(node('strong', '', event.summary || 'Event'));
        description.append(node('small', 'table-secondary', event.source || 'unknown'));
        if (event.relationship_summary) description.append(node('small', 'table-secondary', event.relationship_summary));
        const relatedEvents = Array.isArray(event.related_events) ? event.related_events.slice(0, 5) : [];
        const relatedLinks = relatedEvents.flatMap((relation) => {
          const relatedId = String(relation.event_id || '');
          const targetId = operationDomIds.get(relatedId);
          const targetEvent = operationById.get(relatedId);
          if (!targetId || !targetEvent) return [];
          const relationLabel = relationLabels[String(relation.relation || '')] || 'Related event';
          const targetSummary = String(targetEvent.summary || 'Event');
          const item = node('li');
          const link = node('a', 'operation-related-link', `${relationLabel} · ${targetSummary}`);
          link.href = `#${targetId}`;
          link.dataset.operationRelatedLink = '';
          link.setAttribute('aria-label', `View related event: ${relationLabel} — ${targetSummary}`);
          link.addEventListener('keydown', (event) => {
            if (event.key !== 'Enter' || !focusRelatedOperationEvent(link)) return;
            event.preventDefault();
            event.stopPropagation();
          });
          item.append(link);
          return [item];
        });
        if (relatedLinks.length) {
          const relatedList = node('ul', 'operation-related-events');
          relatedList.setAttribute('aria-label', 'Related events');
          relatedList.append(...relatedLinks);
          description.append(relatedList);
        }
        const status = node('td');
        status.append(node('span', `history-status ${event.severity || 'info'}`, String(event.outcome || 'unknown').replace(/\b\w/g, (letter) => letter.toUpperCase())));
        row.append(when, description, node('td', '', event.target || '—'), node('td', '', event.actor || '—'), status);
        return row;
      }) : [(() => { const row = node('tr'); const cell = node('td', 'table-empty', 'No operations have been observed yet.'); cell.colSpan = 5; row.append(cell); return row; })()]));
      const coverage = $('.operations-timeline-panel .history-coverage-note');
      if (coverage && model.operations_timeline?.coverage?.message) coverage.textContent = model.operations_timeline.coverage.message;
      applyOperationsFilters();
      const currentRows = Array.from(operationBody.querySelectorAll('[data-operation-row]'));
      const rowForFocusKey = (key) => key ? currentRows.find((row) => rowFocusKey(row) === key) : null;
      if (focusedRelatedLabel) {
        const matchingRelatedLinks = $$('[data-operation-related-link]').filter((link) =>
          link.getAttribute('aria-label') === focusedRelatedLabel
        );
        const replacementLink = matchingRelatedLinks.find((link) =>
          rowFocusKey(link.closest('[data-operation-row]')) === focusedRelatedSourceKey
        ) || matchingRelatedLinks[Math.min(Math.max(0, focusedTimelineRowIndex), matchingRelatedLinks.length - 1)];
        if (replacementLink) replacementLink.focus({ preventScroll: true });
        else (rowForFocusKey(focusedTimelineRowKey) || currentRows[Math.min(Math.max(0, focusedTimelineRowIndex), currentRows.length - 1)])
          ?.focus({ preventScroll: true });
      } else if (focusedTimelineRowKey) {
        (rowForFocusKey(focusedTimelineRowKey) || currentRows[Math.min(Math.max(0, focusedTimelineRowIndex), currentRows.length - 1)])
          ?.focus({ preventScroll: true });
      }
    }
  }
}

function localDayStartSeconds(value) {
  const match = /^(\d{4})-(\d{2})-(\d{2})$/.exec(value);
  if (!match) return null;
  const [, yearText, monthText, dayText] = match;
  const year = Number(yearText);
  const month = Number(monthText);
  const day = Number(dayText);
  const start = new Date(0);
  start.setFullYear(year, month - 1, day);
  start.setHours(0, 0, 0, 0);
  if (start.getFullYear() !== year || start.getMonth() !== month - 1 || start.getDate() !== day) return null;
  return start.getTime() / 1000;
}

function localDayEndExclusiveSeconds(value) {
  const start = localDayStartSeconds(value);
  if (start === null) return null;
  const end = new Date(start * 1000);
  end.setDate(end.getDate() + 1);
  return end.getTime() / 1000;
}

function applyOperationsFilters() {
  const query = $('[data-operation-search]')?.value.trim().toLocaleLowerCase() || '';
  const type = $('[data-operation-type-filter]')?.value || 'all';
  const outcome = $('[data-operation-outcome-filter]')?.value || 'all';
  const fromValue = $('[data-history-from]')?.value || '';
  const toValue = $('[data-history-to]')?.value || '';
  const from = fromValue ? localDayStartSeconds(fromValue) : null;
  const to = toValue ? localDayEndExclusiveSeconds(toValue) : null;
  const rows = $$('[data-operation-row]');
  let visible = 0;
  rows.forEach((row) => {
    const created = Number(row.dataset.operationCreated || 0);
    const matches = (!query || row.dataset.operationSearch.includes(query))
      && (type === 'all' || row.dataset.operationType === type)
      && (outcome === 'all' || row.dataset.operationOutcome === outcome || row.dataset.operationSeverity === outcome)
      && (from === null || created >= from)
      && (to === null || created < to);
    row.classList.toggle('is-filtered-out', !matches);
    if (matches) visible += 1;
  });
  const count = $('[data-operation-count]');
  if (count) count.textContent = `${visible} shown · ${rows.length} loaded`;
}

['[data-operation-search]', '[data-operation-type-filter]', '[data-operation-outcome-filter]', '[data-history-from]', '[data-history-to]']
  .forEach((selector) => {
    const control = $(selector);
    control?.addEventListener(control.matches('input[type="search"]') ? 'input' : 'change', applyOperationsFilters);
  });

function focusRelatedOperationEvent(link) {
  const targetId = (link.getAttribute('href') || '').slice(1);
  const target = targetId ? document.getElementById(targetId) : null;
  if (!target) return false;
  if (target.classList.contains('is-filtered-out')) {
    target.classList.remove('is-filtered-out');
    const rows = $$('[data-operation-row]');
    const visible = rows.filter((row) => !row.classList.contains('is-filtered-out')).length;
    const count = $('[data-operation-count]');
    if (count) count.textContent = `${visible} shown · related event outside filters · ${rows.length} loaded`;
  }
  target.focus({ preventScroll: true });
  target.scrollIntoView({ block: 'center', behavior: 'auto' });
  return true;
}

document.addEventListener('click', (event) => {
  const link = event.target.closest('[data-operation-related-link]');
  if (!link) return;
  if (focusRelatedOperationEvent(link)) event.preventDefault();
});

document.addEventListener('keydown', (event) => {
  if (event.key !== 'Enter') return;
  const link = event.target.closest('[data-operation-related-link]');
  if (!link || !focusRelatedOperationEvent(link)) return;
  event.preventDefault();
});

async function refreshServiceHealth() {
  const button = $('[data-service-health-refresh]');
  if (button) button.disabled = true;
  try {
    try {
      const response = await resultOrError(await api('/api/service-health'));
      renderServiceHealth(await response.json());
    } catch (error) {
      markServiceHealthUnavailable();
      toast(error.message, 'error');
      return;
    }
    try {
      const observability = await resultOrError(await api('/api/observability'));
      renderObservability({ observability: await observability.json() });
      toast('Service health checks refreshed.');
    } catch (error) {
      toast('Service health refreshed; deployment observability could not be refreshed.', 'error');
    }
  } finally {
    if (button) button.disabled = false;
  }
}

function showView(requestedView, updateHash = true) {
  const view = viewIds.has(requestedView) ? requestedView : 'overview';
  $$('[data-view]').forEach((section) => { section.hidden = section.dataset.view !== view; });
  $$('.winbox-sidebar [data-view-target]').forEach((item) => {
    const active = item.dataset.viewTarget === view;
    item.classList.toggle('active', active);
    if (active) item.setAttribute('aria-current', 'page');
    else item.removeAttribute('aria-current');
  });
  if (window.matchMedia?.('(max-width: 760px)').matches) {
    $('.winbox-sidebar [data-view-target].active')?.scrollIntoView({ block: 'nearest', inline: 'center', behavior: 'auto' });
  }
  if (updateHash && location.hash !== `#${view}`) history.pushState(null, '', `#${view}`);
  $('.workspace-content')?.scrollTo({ top: 0, behavior: 'auto' });
  if (view === 'profile-security') refreshCertificateSettings();
}

function viewFromHash() {
  return location.hash.slice(1) || 'overview';
}

function hasOpenDialog() {
  return Boolean($('dialog[open]'));
}

function updateRevokeApplyAvailability(form) {
  const target = $('[data-confirm-target]', form)?.textContent.trim() || '';
  const confirmation = form.elements.confirmation.value.trim();
  $('[data-revoke-apply]', form).disabled = !form.elements.review_token.value
    || !target
    || confirmation !== target;
}

function prepareProfileDialog({ userId, userName, delivery = 'zip', legacyCertificate = '', legacyDevice = '', replacementType = '' }) {
  const form = $('#profile-form');
  form.reset();
  form.user_id.value = userId;
  form.delivery.value = delivery;
  form.legacy_certificate.value = legacyCertificate;
  $('[data-profile-user]', form).textContent = userName;
  $('[data-profile-title]', form).textContent = delivery === 'qr' ? 'Issue profile by QR' : 'Issue new profile';
  $('[data-profile-description]', form).textContent = delivery === 'qr'
    ? 'Create a new device certificate and short-lived protected download link. This cannot re-download an earlier profile.'
    : 'Create a new device certificate and protected ZIP. This cannot re-download an earlier profile.';
  $('[data-profile-submit]', form).textContent = 'Review profile request';
  $('[data-profile-submit]', form).disabled = true;
  $('[data-profile-review]', form).hidden = true;
  const migrationNote = $('[data-migration-note]', form);
  if (legacyCertificate) {
    const renewal = replacementType === 'renewal';
    $('[data-profile-title]', form).textContent = renewal ? 'Renew device certificate' : 'Replace legacy profile';
    $('[data-profile-description]', form).textContent = renewal
      ? 'Issue a new certificate under the configured CA. Issuance does not revoke the existing certificate; an expired certificate may already be unusable.'
      : 'Issue a replacement first. The old profile stays active until you test and revoke it.';
    form.device_name.value = `${legacyDevice || 'Replacement'} replacement`.slice(0, 64);
    migrationNote.hidden = false;
    migrationNote.textContent = `${renewal ? 'Renewing' : 'Replacing'} certificate ${legacyCertificate}. No connection will be interrupted.`;
  } else {
    migrationNote.hidden = true;
  }
  openDialog('profile-dialog');
}

let qrAccessCodeTimer = 0;

function showQrDialog(payload, username = 'this user') {
  const dialog = getDialog('qr-dialog');
  const image = $('[data-qr-image]', dialog);
  const accessCode = $('[data-qr-access-code]', dialog);
  image.src = `data:image/svg+xml;charset=utf-8,${encodeURIComponent(payload.qr_svg || '')}`;
  image.alt = `OpenVPN profile download QR code for ${username}`;
  $('[data-qr-url]', dialog).value = payload.download_url || '';
  accessCode.value = payload.access_code || '';
  $('[data-qr-description]', dialog).textContent = `Scan this code to open the private download page for ${username}, then enter the passcode shared separately.`;
  window.clearTimeout(qrAccessCodeTimer);
  qrAccessCodeTimer = window.setTimeout(() => { accessCode.value = ''; }, Math.max(0, Number(payload.expires_in || 600) * 1000));
  dialog.showModal();
}

function validCreatedUserQr(payload) {
  if (!payload || typeof payload !== 'object' || Array.isArray(payload)
      || typeof payload.download_url !== 'string' || payload.download_url.length > 2048
      || typeof payload.access_code !== 'string' || !/^\d{4}-\d{4}-\d{4}$/.test(payload.access_code)
      || typeof payload.qr_svg !== 'string' || payload.qr_svg.length > 524288
      || !/^<svg(?:\s|>)/.test(payload.qr_svg) || !payload.qr_svg.endsWith('</svg>')
      || !Number.isInteger(payload.expires_in) || payload.expires_in <= 0 || payload.expires_in > 86400) return false;
  try {
    const url = new URL(payload.download_url);
    const svg = new DOMParser().parseFromString(payload.qr_svg, 'image/svg+xml');
    const root = svg.documentElement;
    const path = root?.querySelector('path[d]');
    return ['http:', 'https:'].includes(url.protocol) && !url.username && !url.password
      && !url.search && !url.hash && /^\/share\/[A-Za-z0-9_-]+$/.test(url.pathname)
      && root?.localName === 'svg' && root.namespaceURI === 'http://www.w3.org/2000/svg'
      && (path?.getAttribute('d') || '').length >= 100;
  } catch (_) {
    return false;
  }
}

function ambiguousUserCreationResponse(detail = 'the reviewed profile response was invalid') {
  const error = new Error(`RouterOS may already contain the account, but ${detail}. Check VPN Users, Device Profiles, and Change History before retrying.`);
  error.userCreationOutcomeUnknown = true;
  return error;
}

let resizeFrame = 0;
window.addEventListener('resize', () => {
  cancelAnimationFrame(resizeFrame);
  resizeFrame = requestAnimationFrame(() => {
    $$('.session-card').forEach((card) => {
      const samples = histories.get(card.dataset.sessionId) || [];
      if (!samples.length) return;
      drawGraph($('[data-byte-graph]', card), samples, 'txBytes', 'rxBytes', formatRate);
      drawGraph($('[data-packet-graph]', card), samples, 'txPackets', 'rxPackets', formatPacketRate);
    });
  });
});

$$('dialog').forEach((modal) => {
  $$('[data-close]', modal).forEach((button) => button.addEventListener('click', () => modal.close()));
  modal.addEventListener('click', (event) => {
    if (event.target === modal && !(modal.id === 'add-dialog' && $('#add-form')?.getAttribute('aria-busy') === 'true')) modal.close();
  });
  modal.addEventListener('cancel', (event) => {
    if (modal.id === 'add-dialog' && $('#add-form')?.getAttribute('aria-busy') === 'true') event.preventDefault();
  });
  if (modal.id === 'qr-dialog') {
    modal.addEventListener('close', () => {
      window.clearTimeout(qrAccessCodeTimer);
      const accessCode = $('[data-qr-access-code]', modal);
      if (accessCode) accessCode.value = '';
    });
  }
  if (modal.id === 'terminate-dialog') {
    modal.addEventListener('close', () => {
      const queuedSessionId = sessionReviewQueue?.currentId;
      terminationAttempt = null;
      if (!queuedSessionId || !sessionReviewQueue) return;
      const card = activeSessionCards().find((item) => item.dataset.sessionId === queuedSessionId);
      sessionReviewQueue.currentId = null;
      setSessionBulkStatus(`Review closed without disconnecting ${card?.dataset.sessionUser || 'the selected connection'}. It remains selected and requires a fresh individual review to continue.`);
      renderSessionBulkReview();
      updateSessionSelectionControls();
    });
  }
});

$('[data-open-add]')?.addEventListener('click', () => {
  const form = $('#add-form');
  if (form.dataset.createOutcomeUnknown) {
    delete form.dataset.createOutcomeUnknown;
    setBusy(form, false);
  }
  form.reset();
  delete form.dataset.reviewDelivery;
  $('[data-create-review]', form).hidden = true;
  $('[data-delivery="qr"]', form).textContent = 'Review QR';
  $('[data-delivery="zip"]', form).textContent = 'Review ZIP';
  openDialog('add-dialog');
});

$$('[data-open-add]').slice(1).forEach((button) => button.addEventListener('click', () => {
  const form = $('#add-form');
  if (form.dataset.createOutcomeUnknown) {
    delete form.dataset.createOutcomeUnknown;
    setBusy(form, false);
  }
  form.reset();
  delete form.dataset.reviewDelivery;
  $('[data-create-review]', form).hidden = true;
  $('[data-delivery="qr"]', form).textContent = 'Review QR';
  $('[data-delivery="zip"]', form).textContent = 'Review ZIP';
  openDialog('add-dialog');
}));

const bulkRoot = $('[data-bulk-operations]');
let bulkPreviewPayload = null;

function bulkFilters() {
  return {
    query: ($('[data-user-search]')?.value || '').trim(),
    status: $('[data-bulk-status]')?.value || 'all',
    tag: $('[data-bulk-tag]')?.value || '',
  };
}

function connectSocketIO() {
  if (typeof window.io !== 'function') return false;
  try {
    const nativeWebSocket = socketIoEngine === 'asgi';
    const socket = window.io('/telemetry', {
      withCredentials: true,
      transports: nativeWebSocket ? ['websocket', 'polling'] : ['polling'],
      upgrade: nativeWebSocket,
    });
    socketIoSource = socket;
    const onCurrentSocket = (event, callback) => socket.on(event, (...args) => {
      // Closing a degraded socket can still deliver queued callbacks. Once a
      // fallback is selected, ignore those frames so they cannot overwrite the
      // recovered SSE snapshot or restore a misleading Socket.IO indicator.
      if (socketIoSource !== socket) return;
      callback(...args);
    });
    onCurrentSocket('connect', () => {
      socketIoHealth = { state: 'pending', stream_connected: false, receivedAt: Date.now() };
      realtimeConnectionState = realtimeConnectionState === 'reconnecting' || lastLiveSnapshotAt
        ? 'reconnecting'
        : 'connecting';
      updateTelemetryIndicator({ transport: 'socketio' });
    });
    onCurrentSocket('telemetry.health', (health) => {
      if (!health || typeof health !== 'object') return;
      if (health.state === 'degraded' && health.stream_connected !== true) {
        fallbackSocketToSse(socket);
        return;
      }
      const state = health.state === 'healthy'
        ? 'healthy'
        : health.state === 'connecting' ? 'pending' : 'error';
      socketIoHealth = {
        state,
        stream_connected: health.stream_connected === true && state === 'healthy',
        receivedAt: Date.now(),
      };
      if (state === 'healthy') realtimeConnectionState = 'connected';
      updateTelemetryIndicator({ transport: 'socketio' });
    });
    onCurrentSocket('disconnect', () => {
      // A dropped established transport must switch immediately to SSE; a
      // later REST snapshot must not make the disconnected socket look live.
      fallbackSocketToSse(socket);
    });
    onCurrentSocket('telemetry.snapshot', (frame) => updateLiveSnapshot(frame?.payload));
    onCurrentSocket('vpn.session.connected', () => pollStatus({ queueIfInFlight: true }));
    onCurrentSocket('vpn.session.updated', () => pollStatus({ queueIfInFlight: true }));
    onCurrentSocket('vpn.session.disconnected', () => pollStatus({ queueIfInFlight: true }));
    onCurrentSocket('connect_error', () => fallbackSocketToSse(socket));
    return true;
  } catch (_) {
    socketIoSource = null;
    realtimeTransport = 'sse';
    return false;
  }
}

function fallbackSocketToSse(socket) {
  if (socketIoSource !== socket) return;
  const reconnecting = realtimeConnectionState === 'connected'
    || realtimeConnectionState === 'reconnecting'
    || Boolean(lastLiveSnapshotAt);
  // Retire the socket before closing it so its queued disconnect/health/data
  // callbacks are ignored by the identity guard above.
  socketIoSource = null;
  socketIoHealth = null;
  realtimeTransport = 'sse';
  realtimeConnectionState = reconnecting ? 'reconnecting' : 'connecting';
  try { socket.close(); } catch (_) { /* the authenticated SSE fallback still runs */ }
  if (!window.EventSource) {
    updateTelemetryIndicator({ state: 'error', transport: 'sse' });
    return;
  }
  updateTelemetryIndicator({ state: 'pending', transport: 'sse' });
  connectRealtime();
}

async function detectRealtimeTransport() {
  try {
    const response = await resultOrError(await api('/api/telemetry'));
    const payload = await response.json();
    if (payload?.socketio_enabled && payload.transport === 'socketio' && typeof window.io === 'function') {
      realtimeTransport = 'socketio';
      socketIoEngine = payload.socketio_engine === 'asgi' ? 'asgi' : 'polling';
    }
  } catch (_) {
    // The existing SSE stream remains the safe fallback when capability
    // discovery is unavailable or the optional adapter is not installed.
    realtimeTransport = 'sse';
  }
}

function bulkSetStatus(message, error = false) {
  const status = $('[data-bulk-status-message]');
  if (!status) return;
  status.textContent = message;
  status.classList.toggle('error', error);
}

function bulkCards() { return $$('.user-card'); }

function refreshBulkTagOptions() {
  const select = $('[data-bulk-tag]');
  if (!select) return;
  const current = select.value;
  const tags = [...new Set(bulkCards().flatMap((card) => (card.dataset.userTags || '').split(',').map((tag) => tag.trim()).filter(Boolean)))].sort((a, b) => a.localeCompare(b));
  select.replaceChildren(new Option('All tags', ''), ...tags.map((tag) => new Option(tag, tag)));
  select.value = tags.includes(current) ? current : '';
}

function applyBulkFilters() {
  const filters = bulkFilters();
  const query = filters.query.toLocaleLowerCase();
  const cards = bulkCards();
  let visibleCount = 0;
  cards.forEach((card) => {
    const haystack = `${card.dataset.userName} ${card.dataset.userEmail} ${card.dataset.userComment} ${card.dataset.userTags || ''}`.toLocaleLowerCase();
    const matchesQuery = !query || haystack.includes(query);
    const connectionStatusIsFresh = card.dataset.userConnectionStale !== 'true';
    const matchesStatus = filters.status === 'all'
      || (filters.status === 'online' && connectionStatusIsFresh && card.dataset.userConnected === 'true')
      || (filters.status === 'offline' && connectionStatusIsFresh && card.dataset.userConnected !== 'true' && card.dataset.userDisabled !== 'true')
      || (filters.status === 'suspended' && card.dataset.userDisabled === 'true');
    const matchesTag = !filters.tag || (card.dataset.userTags || '').split(',').map((tag) => tag.trim()).includes(filters.tag);
    const matches = matchesQuery && matchesStatus && matchesTag;
    card.classList.toggle('is-filtered-out', !matches);
    if (matches) visibleCount += 1;
  });
  const empty = $('[data-user-filter-empty]');
  if (empty) {
    empty.hidden = cards.length === 0 || visibleCount > 0;
    $('strong', empty).textContent = query
      ? 'No users match your search'
      : 'No users match these filters';
  }
  updateBulkSelection();
}

function updateBulkSelection() {
  const selected = $$('[data-user-select]:checked').length;
  const count = $('[data-bulk-selection]');
  if (count) count.textContent = `${selected} selected`;
  const actionControls = $('[data-bulk-action-controls]');
  if (actionControls) actionControls.hidden = selected === 0;
  const action = $('[data-bulk-action]')?.value || '';
  const previewButton = $('[data-bulk-preview]');
  const allowed = action !== 'revoke' || bulkRoot?.dataset.canBulkRevoke === 'true';
  const reason = $('[data-bulk-reason]')?.value.trim() || '';
  const reasonRequired = ['suspend', 'revoke'].includes(action);
  if (previewButton) previewButton.disabled = !selected || !action || !allowed || (reasonRequired && reason.length < 12);
}

function selectedBulkUsers() { return $$('[data-user-select]:checked').map((input) => input.closest('.user-card')?.dataset.userId).filter(Boolean); }

function renderBulkReview(payload) {
  const review = $('[data-bulk-review]');
  if (!review) return;
  bulkPreviewPayload = payload;
  review.replaceChildren();
  const title = node('strong', '', `${payload.action} preview · ${payload.selected} selected`);
  const summary = node('small', '', `${payload.reason ? `Reason: ${payload.reason}. ` : ''}Nothing has changed yet. Review the result and type the exact confirmation phrase to apply it.`);
  const list = node('ul');
  (payload.users || []).forEach((user) => {
    const item = node('li');
    item.append(node('b', '', user.username), node('span', '', user.state === 'will_revoke' ? `${user.profiles} profile(s)` : user.state.replaceAll('_', ' ')));
    list.append(item);
  });
  const confirmation = node('input');
  confirmation.type = 'text'; confirmation.placeholder = payload.confirmation; confirmation.dataset.bulkConfirmation = 'true'; confirmation.autocomplete = 'off';
  const apply = node('button', 'danger', 'Apply reviewed operation');
  apply.type = 'button'; apply.disabled = true; apply.dataset.bulkApply = 'true';
  confirmation.addEventListener('input', () => { apply.disabled = confirmation.value.trim() !== payload.confirmation; });
  apply.addEventListener('click', async () => {
    apply.disabled = true;
    bulkSetStatus('Applying the reviewed operation and recording a redacted audit event…');
    try {
      const response = await resultOrError(await api('/api/bulk/apply', { method: 'POST', body: { action: payload.action, tag: payload.tag || '', reason: payload.reason || '', user_ids: selectedBulkUsers(), confirmation: confirmation.value.trim(), review_token: payload.review_token } }));
      const result = await response.json();
      const message = result.status === 'partial' ? 'Applied with partial failures; review the per-user results below.' : 'Bulk operation applied successfully.';
      bulkSetStatus(message, result.status === 'partial');
      toast(message, result.status === 'partial' ? 'error' : 'success');
      const outcomes = node('ul', 'bulk-outcomes');
      (result.outcomes || []).forEach((outcome) => {
        const details = [];
        if (outcome.disconnected) details.push(`${outcome.disconnected} disconnected`);
        if (Number.isInteger(outcome.remaining_sessions)) details.push(`${outcome.remaining_sessions} remaining`);
        if (Number.isInteger(outcome.revoked)) details.push(`${outcome.revoked} revoked`);
        if (Number.isInteger(outcome.failed) && outcome.failed) details.push(`${outcome.failed} failed`);
        if (Number.isInteger(outcome.unknown) && outcome.unknown) details.push(`${outcome.unknown} unverified`);
        if (outcome.reason) details.push(String(outcome.reason).replaceAll('_', ' '));
        outcomes.append(node('li', `bulk-outcome ${outcome.status || 'unknown'}`, `${outcome.username}: ${outcome.status || 'unknown'}${details.length ? ` · ${details.join(' · ')}` : ''}`));
      });
      const previous = $('[data-bulk-outcomes]', review);
      previous?.remove();
      outcomes.dataset.bulkOutcomes = 'true';
      review.append(node('strong', '', 'RouterOS results'), outcomes);
      apply.disabled = true;
      await pollStatus();
      applyBulkFilters();
    } catch (error) {
      bulkPreviewPayload = null;
      review.replaceChildren();
      review.hidden = true;
      bulkSetStatus(`${error.message} The review is no longer reusable; generate a fresh preview and verify current RouterOS state before retrying.`, true);
    }
  });
  const controls = node('div', 'bulk-review-controls');
  controls.append(node('label', '', 'Type confirmation'), confirmation, apply);
  review.append(title, summary, list, controls);
  review.hidden = false;
}

async function loadBulkViews() {
  const select = $('[data-saved-view]');
  if (!select) return;
  try {
    const response = await resultOrError(await api('/api/bulk/views'));
    const payload = await response.json();
    select.replaceChildren(new Option('Load a saved view', ''), ...(payload.views || []).map((view) => new Option(view.name, view.id)));
    select.dataset.views = JSON.stringify(payload.views || []);
  } catch (error) { bulkSetStatus(`Saved views unavailable: ${error.message}`, true); }
}

if (bulkRoot) {
  refreshBulkTagOptions();
  applyBulkFilters();
  loadBulkViews();
  $('[data-user-search]')?.addEventListener('input', applyBulkFilters);
  $('[data-bulk-status]')?.addEventListener('change', applyBulkFilters);
  $('[data-bulk-tag]')?.addEventListener('change', applyBulkFilters);
  $('[data-bulk-action]')?.addEventListener('change', (event) => {
    $('[data-bulk-tag-input]')?.toggleAttribute('hidden', event.currentTarget.value !== 'tag');
    $('[data-bulk-reason-input]')?.toggleAttribute('hidden', !['suspend', 'revoke'].includes(event.currentTarget.value));
    $('[data-bulk-reason]').value = '';
    $('[data-bulk-review]')?.replaceChildren();
    $('[data-bulk-review]')?.setAttribute('hidden', '');
    bulkPreviewPayload = null;
    updateBulkSelection();
  });
  $('[data-bulk-reason]')?.addEventListener('input', () => {
    $('[data-bulk-review]')?.replaceChildren();
    $('[data-bulk-review]')?.setAttribute('hidden', '');
    bulkPreviewPayload = null;
    updateBulkSelection();
  });
  $('[data-bulk-select-visible]')?.addEventListener('click', () => { $$('[data-user-select]').filter((input) => !input.closest('.user-card')?.classList.contains('is-filtered-out')).forEach((input) => { input.checked = true; }); updateBulkSelection(); });
  $('[data-bulk-clear]')?.addEventListener('click', () => { $$('[data-user-select]').forEach((input) => { input.checked = false; }); updateBulkSelection(); });
  $$('[data-user-select]').forEach((input) => input.addEventListener('change', updateBulkSelection));
  $('[data-bulk-preview]')?.addEventListener('click', async () => {
    const action = $('[data-bulk-action]')?.value || '';
    const body = { action, user_ids: selectedBulkUsers(), tag: $('[data-bulk-tag-value]')?.value.trim() || '', reason: $('[data-bulk-reason]')?.value.trim() || '' };
    bulkSetStatus('Generating a review-only preview…');
    try { renderBulkReview(await (await resultOrError(await api('/api/bulk/preview', { method: 'POST', body }))).json()); bulkSetStatus('Review the selected users and confirm the exact phrase before applying.'); }
    catch (error) { bulkSetStatus(error.message, true); }
  });
  $('[data-save-view]')?.addEventListener('click', async () => {
    const name = $('[data-saved-view-name]')?.value.trim();
    if (!name) { bulkSetStatus('Enter a name for this saved view first.', true); return; }
    try { await resultOrError(await api('/api/bulk/views', { method: 'POST', body: { name, filters: bulkFilters() } })); $('[data-saved-view-name]').value = ''; await loadBulkViews(); bulkSetStatus('Saved view stored without credentials or profile contents.'); toast('Saved view created.'); }
    catch (error) { bulkSetStatus(error.message, true); }
  });
  $('[data-saved-view]')?.addEventListener('change', (event) => {
    const views = JSON.parse(event.currentTarget.dataset.views || '[]');
    if ($('[data-delete-view]')) $('[data-delete-view]').disabled = !event.currentTarget.value;
    const view = views.find((item) => item.id === event.currentTarget.value);
    if (!view) return;
    const filters = view.filters || {};
    if ($('[data-user-search]')) $('[data-user-search]').value = filters.query || '';
    if ($('[data-bulk-status]')) $('[data-bulk-status]').value = filters.status || 'all';
    if ($('[data-bulk-tag]')) $('[data-bulk-tag]').value = filters.tag || '';
    applyBulkFilters();
    bulkSetStatus(`Loaded saved view “${view.name}”.`);
  });
  $('[data-delete-view]')?.addEventListener('click', async () => {
    const select = $('[data-saved-view]');
    if (!select?.value) return;
    try { await resultOrError(await api(`/api/bulk/views/${encodeURIComponent(select.value)}`, { method: 'DELETE' })); await loadBulkViews(); bulkSetStatus('Saved view deleted.'); }
    catch (error) { bulkSetStatus(error.message, true); }
  });
}

const sessionBulkControls = $('[data-session-bulk-controls]');
if (sessionBulkControls) {
  updateSessionSelectionControls();
  document.addEventListener('change', (event) => {
    const input = event.target.closest('[data-session-select]');
    if (!input) return;
    if (sessionReviewQueue) {
      cancelSessionBulkReview('Selection changed. The remaining review queue was canceled; no queued disconnect was applied.');
    }
    if (input.checked) selectedSessionIds.add(input.value);
    else selectedSessionIds.delete(input.value);
    updateSessionSelectionControls();
    setSessionBulkStatus(`${selectedSessionIds.size} active connection${selectedSessionIds.size === 1 ? '' : 's'} selected. Each needs its own review and confirmation.`);
  });
  $('[data-session-select-all]', sessionBulkControls)?.addEventListener('change', (event) => {
    if (sessionReviewQueue) {
      cancelSessionBulkReview('Selection changed. The remaining review queue was canceled; no queued disconnect was applied.');
    }
    const inputs = $$('[data-session-select]').filter((input) => !input.disabled);
    if (event.currentTarget.checked) inputs.forEach((input) => selectedSessionIds.add(input.value));
    else inputs.forEach((input) => selectedSessionIds.delete(input.value));
    updateSessionSelectionControls();
    setSessionBulkStatus(`${selectedSessionIds.size} active connection${selectedSessionIds.size === 1 ? '' : 's'} selected. Each needs its own review and confirmation.`);
  });
  $('[data-session-selection-clear]', sessionBulkControls)?.addEventListener('click', () => {
    cancelSessionBulkReview();
    selectedSessionIds.clear();
    updateSessionSelectionControls();
    setSessionBulkStatus('Selection cleared. No connection was changed.');
  });
  $('[data-session-review-selected]', sessionBulkControls)?.addEventListener('click', beginSessionBulkReview);
  $('[data-session-review-next]', sessionBulkControls)?.addEventListener('click', reviewNextSession);
  $('[data-session-review-cancel]', sessionBulkControls)?.addEventListener('click', () => {
    cancelSessionBulkReview('Remaining reviews canceled. Any connection already confirmed remains disconnected; pending connections were not changed.');
  });
}

function applyHistoryFilters() {
  const query = $('[data-history-search]')?.value.trim().toLocaleLowerCase() || '';
  const category = $('[data-history-category]')?.value || 'all';
  const outcome = $('[data-history-outcome]')?.value || 'all';
  const fromValue = $('[data-history-from]')?.value || '';
  const toValue = $('[data-history-to]')?.value || '';
  const from = fromValue ? new Date(`${fromValue}T00:00:00`).getTime() / 1000 : null;
  const to = toValue ? new Date(`${toValue}T00:00:00`).getTime() / 1000 + 86400 : null;
  const rows = $$('[data-history-row]');
  let shown = 0;
  rows.forEach((row) => {
    const created = Number(row.dataset.historyCreated || 0);
    const matches = (!query || row.dataset.historySearch.includes(query))
      && (category === 'all' || row.dataset.historyCategory === category)
      && (outcome === 'all' || row.dataset.historyOutcome === outcome)
      && (from === null || created >= from)
      && (to === null || created < to);
    row.classList.toggle('is-filtered-out', !matches);
    if (matches) shown += 1;
  });
  const count = $('[data-history-count]');
  if (count) count.textContent = `${shown} shown · ${rows.length} loaded`;
}

['[data-history-search]', '[data-history-category]', '[data-history-outcome]', '[data-history-from]', '[data-history-to]']
  .forEach((selector) => {
    const control = $(selector);
    control?.addEventListener(control.matches('input[type="search"]') ? 'input' : 'change', applyHistoryFilters);
  });

$('[data-connection-search]')?.addEventListener('input', (event) => {
  applyConnectionSearch();
});
$('[data-connection-status-filter]')?.addEventListener('change', applyConnectionSearch);

document.addEventListener('click', async (event) => {
  const trigger = event.target.closest('[data-view-target]');
  if (!trigger || trigger.disabled) return;
  event.preventDefault();
  showView(trigger.dataset.viewTarget);
});

window.addEventListener('hashchange', () => showView(viewFromHash(), false));

document.addEventListener('click', async (event) => {
  const button = event.target.closest('button');
  if (!button) return;
  const row = button.closest('[data-user-id]');
  if (button.matches('[data-open-template-create]')) {
    const form = $('#template-form');
    form.reset();
    form.notifications.checked = true;
    openDialog('template-dialog');
  } else if (button.matches('[data-select-template]')) {
    const form = $('[data-template-apply]');
    form.template_id.value = button.dataset.selectTemplate;
    showView('policy-templates');
    form.scrollIntoView({ block: 'center', behavior: 'smooth' });
    toast('Template selected. Choose users, then preview the differences.');
  } else if (button.matches('[data-create-device]') || button.matches('[data-profile]') || button.matches('[data-download-profile]') || button.matches('[data-qr-profile]') || button.matches('[data-migrate-profile]')) {
    const userId = button.dataset.userId || row?.dataset.userId;
    const userName = button.dataset.userName || row?.dataset.userName;
    if (!userId || !userName) {
      toast('This user no longer exists. Refresh the page and try again.', 'error');
      return;
    }
    prepareProfileDialog({
      userId,
      userName,
      delivery: button.matches('[data-qr-profile]') ? 'qr' : 'zip',
      legacyCertificate: button.dataset.legacyCertificate || '',
      legacyDevice: button.dataset.legacyDevice || '',
      replacementType: button.dataset.replacementType || '',
    });
  } else if (button.matches('[data-duplicate]') && row) {
    const form = $('#duplicate-form');
    form.reset();
    delete form.dataset.reviewReady;
    $('[data-create-review]', form).hidden = true;
    $('button[type="submit"]', form).textContent = 'Review account';
    form.source_id.value = row.dataset.userId;
    form.username.value = `${row.dataset.userName}-copy`.slice(0, 64);
    form.email.value = '';
    form.comment.value = `Copy of ${row.dataset.userName}`;
    $('[data-duplicate-source]', form).textContent = row.dataset.userName;
    openDialog('duplicate-dialog');
  } else if (button.matches('[data-edit]') && row) {
    const form = $('#edit-form');
    if (!$('#edit-reason', form)) {
      const reason = node('label', '', 'Reason for this change');
      const input = node('textarea'); input.id = 'edit-reason'; input.name = 'reason'; input.required = true; input.minLength = 12; input.maxLength = 240;
      reason.append(input);
      const footer = $('footer', form);
      const review = node('p'); review.id = 'edit-review'; review.hidden = true; review.setAttribute('role', 'status');
      const preview = node('button', 'quiet', 'Preview changes'); preview.type = 'button'; preview.id = 'edit-preview';
      footer.before(reason, review, preview);
    }
    form.reset();
    delete form.dataset.userReviewToken;
    $('[type="submit"]', form).disabled = true;
    form.user_id.value = row.dataset.userId;
    form.comment.value = row.dataset.userComment === 'No description' ? '' : row.dataset.userComment;
    form.email.value = row.dataset.userEmail === 'Email not assigned' ? '' : row.dataset.userEmail;
    form.policy.value = row.dataset.userPolicy || 'full-tunnel';
    if (row.dataset.userExpires && Number(row.dataset.userExpires) > Math.floor(Date.now() / 1000) && !form.expiry.querySelector('option[value="keep"]')) {
      form.expiry.insertBefore(new Option('Keep current', 'keep'), form.expiry.options[0]);
    }
    form.expiry.value = row.dataset.userExpires && Number(row.dataset.userExpires) > Math.floor(Date.now() / 1000) ? 'keep' : 'never';
    form.max_sessions.value = row.dataset.userMaxSessions || '5';
    const currentRate = row.dataset.userRateLimit || '0';
    if (currentRate !== '0' && !form.rate_limit_kbps.querySelector(`option[value="${currentRate}"]`)) {
      form.rate_limit_kbps.insertBefore(new Option(`Current limit (${currentRate} Kbps)`, currentRate), form.rate_limit_kbps.options[1] || null);
    }
    form.rate_limit_kbps.value = currentRate;
    form.quota_mb.value = row.dataset.userQuota || '0';
    form.schedule.value = row.dataset.userSchedule || 'always';
    form.dns_mode.value = row.dataset.userDns || 'router';
    form.notifications.checked = row.dataset.userNotifications !== 'false';
    form.disabled.checked = row.dataset.userDisabled === 'true';
    $('[data-edit-user]', form).textContent = row.dataset.userName;
    openDialog('edit-dialog');
  } else if (button.matches('[data-copy-username]') && row) {
    try {
      await copyText(row.dataset.userName);
      toast(`Username ${row.dataset.userName} copied.`);
    } catch (_) {
      toast('The browser could not copy the username.', 'error');
    }
  } else if (button.matches('[data-copy-share]')) {
    try {
      await copyText($('[data-qr-url]')?.value || '');
      toast('Download link copied.');
    } catch (_) {
      toast('The browser could not copy the download link.', 'error');
    }
  } else if (button.matches('[data-copy-share-code]')) {
    const accessCode = $('[data-qr-access-code]')?.value || '';
    if (!accessCode) {
      toast('This passcode has expired. Create a new profile link.', 'error');
      return;
    }
    try {
      await copyText(accessCode);
      toast('Passcode copied. Send it separately; clipboard history may retain it.');
    } catch (_) {
      toast('The browser could not copy the passcode.', 'error');
    }
  } else if (button.matches('[data-copy-vpn-endpoint]')) {
    try {
      await copyText(button.dataset.copyVpnEndpoint || '');
      toast('VPN endpoint copied.');
    } catch (_) {
      toast('The browser could not copy the VPN endpoint.', 'error');
    }
  } else if (button.matches('[data-admin-account-revoke]')) {
    const username = button.dataset.username || '';
    if (!username) return;
    const form = $('#admin-session-reauth-form');
    delete form.dataset.sessionId;
    delete form.dataset.revokeOthers;
    form.dataset.revokeAccount = username;
    form.reset();
    $('#admin-session-reauth-confirmation-field').hidden = false;
    $('#admin-session-reauth-confirmation').required = true;
    $('#admin-session-reauth-confirmation-field span').textContent =
      'Type REVOKE ALL DASHBOARD SESSIONS FOR ' + username;
    $('#admin-session-reauth-title').textContent = 'End all dashboard sessions for this account?';
    $('#admin-session-reauth-description').textContent =
      'This signs out every dashboard login for ' + username + '. VPN tunnels stay connected.';
    $('#admin-session-reauth-submit').textContent = 'Verify and end all sessions';
    openDialog('admin-session-reauth-dialog');
    $('#admin-session-reauth-confirmation')?.focus();
  } else if (button.matches('[data-admin-session-revoke]')) {
    const sessionId = button.dataset.sessionId || '';
    if (!sessionId) return;
    const form = $('#admin-session-reauth-form');
    form.dataset.sessionId = sessionId;
    delete form.dataset.revokeOthers;
    delete form.dataset.revokeAccount;
    form.reset();
    $('#admin-session-reauth-confirmation-field').hidden = true;
    $('#admin-session-reauth-confirmation').required = false;
    $('#admin-session-reauth-confirmation-field span').textContent = 'Type SIGN OUT MY OTHER SESSIONS';
    $('#admin-session-reauth-title').textContent = 'Revoke administrator session';
    $('#admin-session-reauth-description').textContent = 'Confirm your RouterOS account password to end this dashboard login.';
    $('#admin-session-reauth-submit').textContent = 'Verify and revoke session';
    openDialog('admin-session-reauth-dialog');
    $('#admin-session-reauth-password')?.focus();
  } else if (button.matches('[data-own-session-revoke-others]')) {
    const form = $('#admin-session-reauth-form');
    delete form.dataset.sessionId;
    delete form.dataset.revokeAccount;
    form.dataset.revokeOthers = 'true';
    form.reset();
    $('#admin-session-reauth-confirmation-field').hidden = false;
    $('#admin-session-reauth-confirmation').required = true;
    $('#admin-session-reauth-confirmation-field span').textContent = 'Type SIGN OUT MY OTHER SESSIONS';
    $('#admin-session-reauth-title').textContent = 'Sign out my other sessions?';
    $('#admin-session-reauth-description').textContent = 'This affects only dashboard logins for your RouterOS account.';
    $('#admin-session-reauth-submit').textContent = 'Verify and sign out my other sessions';
    openDialog('admin-session-reauth-dialog');
    $('#admin-session-reauth-confirmation')?.focus();
  } else if (button.matches('[data-open-session-reauth]')) {
    const form = $('#session-reauthenticate-form');
    form?.reset();
    openDialog('session-reauthenticate-dialog');
    $('#session-reauthenticate-password')?.focus();
  } else if (button.matches('[data-alert-ack]')) {
    button.disabled = true;
    try {
      await resultOrError(await api(`/api/alerts/${encodeURIComponent(button.dataset.alertAck)}/ack`, { method: 'POST' }));
      button.closest('[data-alert-id]')?.remove();
      toast('Alert acknowledged.');
    } catch (error) {
      toast(error.message, 'error');
      button.disabled = false;
    }
  } else if (button.matches('[data-suspend]') && row) {
    const form = $('#suspend-form');
    form.reset();
    form.user_id.value = row.dataset.userId;
    $('[data-suspend-user]', form).textContent = row.dataset.userName;
    $('[data-confirm-target]', form).textContent = row.dataset.userName;
    form.dataset.suspendUsername = row.dataset.userName;
    form.elements.review_token.value = '';
    $('[data-suspend-review]', form).disabled = true;
    $('button[type="submit"]', form).disabled = true;
    const impact = $('[data-suspend-impact]', form);
    openDialog('suspend-dialog');
    impact.textContent = 'Enter a reason, then review the current account and active sessions.';
  } else if (button.matches('[data-restore]') && row) {
    button.disabled = true;
    try {
      const path = `/api/users/${encodeURIComponent(row.dataset.userId)}/restore`;
      const previewResponse = await resultOrError(await api(`${path}/preview`, { method: 'POST', body: {} }));
      const preview = await previewResponse.json();
      await resultOrError(await api(path, { method: 'POST', body: { review_token: preview.review_token } }));
      toast(`VPN access restored for ${row.dataset.userName}.`);
      setTimeout(() => location.reload(), 450);
    } catch (error) {
      toast(error.message, 'error');
      button.disabled = false;
    }
  } else if (button.matches('[data-delete]') && row) {
    const form = $('#delete-form');
    form.reset();
    form.user_id.value = row.dataset.userId;
    form.review_token.value = '';
    $('[data-delete-user]', form).textContent = row.dataset.userName;
    $('[data-confirm-target]', form).textContent = row.dataset.userName;
    form.dataset.deleteUsername = row.dataset.userName;
    const apply = $('button[type="submit"]', form);
    apply.disabled = true;
    openDialog('delete-dialog');
    $('[data-delete-review]', form).disabled = true;
    setStatus(form, 'Enter a reason, then review the account and managed certificates before removal.');
  } else if (button.matches('[data-migration-step]')) {
    const step = button.dataset.migrationStep;
    const stepDescription = step === 'tested'
      ? 'Only confirm after connecting with the replacement profile. The app will require RouterOS to show an active session for this VPN user, but RouterOS cannot prove which client certificate that session used.'
      : 'Only confirm after you have imported the replacement profile on the VPN device. This step does not revoke the old certificate.';
    if (!window.confirm(stepDescription)) return;
    button.disabled = true;
    try {
      const legacyCertificate = button.dataset.legacyCertificate || '';
      await resultOrError(await api(
        `/api/profile-migrations/${encodeURIComponent(legacyCertificate)}/steps/${encodeURIComponent(step)}`,
        { method: 'POST', body: {} },
      ));
      toast(step === 'tested'
        ? 'Connection test recorded as operator-confirmed.'
        : 'Profile import recorded as operator-confirmed.');
      await refreshCertificateMigrationPanel();
    } catch (error) {
      toast(error.message, 'error');
      button.disabled = false;
    }
  } else if (button.matches('[data-device-revoke]')) {
    const form = $('#revoke-device-form');
    form.reset();
    form.device_id.value = button.dataset.deviceId;
    form.dataset.revokeKind = button.dataset.revokeKind === 'legacy' ? 'legacy' : 'device';
    $('[data-revoke-device-name]', form).textContent = button.dataset.deviceName || 'This device';
    $('[data-confirm-target]', form).textContent = button.dataset.deviceName || 'This device';
    $('[data-revoke-summary]', form).hidden = true;
    $('[data-revoke-review]', form).hidden = false;
    $('[data-revoke-apply]', form).disabled = true;
    openDialog('revoke-device-dialog');
  } else if (button.matches('[data-terminate]')) {
    const sessionId = String(button.dataset.sessionId || '');
    if (sessionReviewQueue && sessionReviewQueue.currentId !== sessionId) {
      cancelSessionBulkReview('A separate single-session review was opened. The remaining queue was canceled; no queued disconnect was applied.');
    }
    const form = $('#terminate-form');
    const sessionCard = button.closest('.session-card');
    form.reset();
    form.session_id.value = button.dataset.sessionId;
    $('button[type="submit"]', form).disabled = true;
    $('[data-terminate-user]', form).textContent = sessionCard.dataset.sessionUser || 'VPN device';
    $('[data-confirm-target]', form).textContent = sessionCard.dataset.sessionUser || 'VPN device';
    const facts = $$('dd', sessionCard).map((item) => item.textContent.trim());
    $('[data-terminate-detail]', form).textContent = `${facts[0] || 'VPN session'} · ${facts[1] || 'unknown source'}`;
    openDialog('terminate-dialog');
    $('[data-terminate-review]', form).disabled = false;
    setStatus(form, 'Enter a reason and review the current live session before disconnecting it.');
  }
  button.closest('details')?.removeAttribute('open');
});

$('#add-form')?.addEventListener('submit', async (event) => {
  event.preventDefault();
  const form = event.currentTarget;
  const data = new FormData(form);
  const delivery = event.submitter?.dataset.delivery || 'zip';
  setBusy(form, true);
  const controller = new AbortController();
  const requestDeadline = setTimeout(() => controller.abort(), 120000);
  try {
    const values = Object.fromEntries(data);
    values.delivery = delivery;
    if (!data.get('review_token') || form.dataset.reviewDelivery !== delivery) {
      const previewValues = { ...values };
      delete previewValues.password;
      delete previewValues.key_passphrase;
      delete previewValues.review_token;
      setStatus(form, 'Checking username availability and reviewing requested access…');
      const previewResponse = await api('/api/users/preview', { method: 'POST', body: previewValues, signal: controller.signal, preserveSessionOnUnauthorized: true });
      if (previewResponse.status === 401) throw new Error('Your session expired. Close this dialog and sign in again.');
      await resultOrError(previewResponse);
      const preview = await previewResponse.json();
      form.elements.review_token.value = preview.review_token || '';
      form.dataset.reviewDelivery = delivery;
      $('[data-create-review]', form).textContent = `Reviewed: ${preview.username} · ${preview.email} · ${preview.device} · ${preview.delivery} · ${preview.policy} · ${preview.dns_mode} DNS · ${preview.max_sessions} device limit · ${preview.rate_limit_kbps || 'unlimited'} Kbit/s · ${preview.quota_mb || 'no'} MB quota · ${preview.schedule || 'anytime'} · notifications ${preview.notifications ? 'on' : 'off'} · reason: ${preview.reason} · ${preview.comment || 'no comment'}. Passwords and private-key passphrase are not included in the review.`;
      $('[data-create-review]', form).hidden = false;
      $('[data-delivery="qr"]', form).textContent = delivery === 'qr' ? 'Create QR' : 'Review QR';
      $('[data-delivery="zip"]', form).textContent = delivery === 'zip' ? 'Create and download' : 'Review ZIP';
      setStatus(form, 'Review the details above, then choose the delivery action to create access.');
      setBusy(form, false);
      return;
    }
    values.review_token = data.get('review_token');
    setStatus(form, 'Creating RouterOS access and issuing the reviewed profile…');
    let response;
    // Never automatically replay a create while session reauthentication is in flight.
    try { response = await api('/api/users', { method: 'POST', body: values, signal: controller.signal, preserveSessionOnUnauthorized: true, preserveSessionOnRedirect: true }); }
    catch (_) { throw ambiguousUserCreationResponse('the creation request did not complete'); }
    // An intermediary can replace any error response after an upstream write.
    if (!response.ok) throw ambiguousUserCreationResponse('the server returned an error');
    if (delivery === 'qr') {
      const contentType = (response.headers.get('content-type') || '').split(';', 1)[0].trim().toLowerCase();
      if (contentType !== 'application/json') {
        throw ambiguousUserCreationResponse();
      }
      let payload;
      try { payload = await response.json(); } catch (_) { throw ambiguousUserCreationResponse(); }
      if (!validCreatedUserQr(payload)) throw ambiguousUserCreationResponse();
      try { showQrDialog(payload, data.get('username')); }
      catch (_) { throw ambiguousUserCreationResponse('the QR profile could not be displayed'); }
      form.closest('dialog')?.close();
      setBusy(form, false);
      toast(`User ${data.get('username')} created. QR code ready.`);
      return;
    }
    const expectedContentType = delivery === 'zip' ? 'application/zip' : 'application/x-openvpn-profile';
    const contentType = (response.headers.get('content-type') || '').split(';', 1)[0].trim().toLowerCase();
    if (contentType !== expectedContentType) {
      throw ambiguousUserCreationResponse();
    }
    let profileBlob;
    try {
      profileBlob = await response.blob();
      if (delivery === 'zip') {
        const header = new Uint8Array(await profileBlob.slice(0, 4).arrayBuffer());
        if (profileBlob.size < 30 || header.length !== 4
            || header[0] !== 0x50 || header[1] !== 0x4b || header[2] !== 0x03 || header[3] !== 0x04) {
          throw new Error('invalid ZIP header');
        }
      }
      await downloadResponse(response, `${data.get('username')}.zip`, profileBlob);
    } catch (_) { throw ambiguousUserCreationResponse('the profile download could not be verified'); }
    setStatus(form, 'Profile ZIP downloaded successfully.');
    toast(`User ${data.get('username')} created and profile downloaded.`);
    setTimeout(() => location.reload(), 700);
  } catch (error) {
    setStatus(form, error.message, true);
    if (error.status === 409) {
      form.elements.review_token.value = '';
      delete form.dataset.reviewDelivery;
      $('[data-create-review]', form).hidden = true;
      $('[data-delivery="qr"]', form).textContent = 'Review QR';
      $('[data-delivery="zip"]', form).textContent = 'Review ZIP';
    }
    setBusy(form, false);
    if (error.userCreationOutcomeUnknown) {
      form.dataset.createOutcomeUnknown = 'true';
      $$('button[type="submit"]', form).forEach((button) => { button.disabled = true; });
    }
  } finally {
    clearTimeout(requestDeadline);
  }
});

$('#add-form')?.addEventListener('input', (event) => {
  if (!event.target.name || event.target.name === 'review_token') return;
  const form = event.currentTarget;
  form.elements.review_token.value = '';
  delete form.dataset.reviewDelivery;
  $('[data-create-review]', form).hidden = true;
  $('[data-delivery="qr"]', form).textContent = 'Review QR';
  $('[data-delivery="zip"]', form).textContent = 'Review ZIP';
});

// Keep native dialog submission disabled until both the review/create and
// review-invalidation handlers have been installed successfully.
const initializedAddForm = $('#add-form');
if (initializedAddForm) {
  $$('button[type="submit"]', initializedAddForm).forEach((button) => { button.disabled = false; });
  $('[data-add-init-status]', initializedAddForm).hidden = true;
}

$('#profile-form')?.addEventListener('submit', async (event) => {
  event.preventDefault();
  const form = event.currentTarget;
  const data = new FormData(form);
  setBusy(form, true);
  try {
    const delivery = data.get('delivery') || 'zip';
    const intent = {
      device_name: data.get('device_name'), delivery,
      reason: data.get('reason'),
      legacy_certificate: data.get('legacy_certificate') || '',
    };
    if (!data.get('review_token')) {
      setStatus(form, 'Checking the current user policy and certificate state…');
      const response = await resultOrError(await api(`/api/users/${encodeURIComponent(data.get('user_id'))}/profiles/preview`, { method: 'POST', body: intent }));
      const preview = await response.json();
      form.elements.review_token.value = preview.review_token || '';
      const migration = preview.replacement_type === 'renewal'
        ? ' This issues a new certificate under the configured CA without revoking the existing certificate. An expired certificate may already be unusable.'
        : preview.legacy_migration
          ? ' The previous profile remains active; this does not revoke or disconnect it.'
        : '';
      $('[data-profile-review]', form).textContent = `Reviewed: ${preview.user} · ${preview.device} · ${preview.policy} · ${preview.dns_mode} DNS · ${preview.delivery}. Reason: ${preview.reason}.${migration} Private-key passphrase is not part of the review.`;
      $('[data-profile-review]', form).hidden = false;
      $('[data-profile-submit]', form).textContent = delivery === 'qr' ? 'Create and show QR' : 'Create and download .zip';
      $('[data-profile-submit]', form).disabled = !preview.review_token;
      setStatus(form, 'Review the details above, then select the button again to issue the profile.');
      setBusy(form, false);
      return;
    }
    setStatus(form, 'Creating a RouterOS checkpoint and issuing the reviewed profile…');
    const response = await resultOrError(await api(`/api/users/${encodeURIComponent(data.get('user_id'))}/profiles`, { method: 'POST', body: { ...intent, key_passphrase: data.get('key_passphrase'), review_token: data.get('review_token') } }));
    if (delivery === 'qr') {
      const payload = await response.json();
      const username = $('[data-profile-user]', form).textContent;
      form.closest('dialog')?.close();
      toast('QR code ready for the new device.');
      showQrDialog(payload, username);
      return;
    }
    await downloadResponse(response, 'openvpn-profile.zip');
    setStatus(form, 'Profile ZIP downloaded successfully.');
    toast(data.get('legacy_certificate') ? 'Replacement profile generated. Import and test it before revoking the old certificate.' : 'New device profile generated and downloaded.');
    if (data.get('legacy_certificate')) {
      form.closest('dialog')?.close();
      try {
        await refreshCertificateMigrationPanel();
      } catch (_) {
        toast('Replacement profile downloaded, but status could not refresh. Check Device Profiles before retiring the old certificate.', 'error');
      }
    } else {
      setTimeout(() => location.reload(), 700);
    }
  } catch (error) {
    setStatus(form, error.message, true);
    if (error.status === 409) {
      form.elements.review_token.value = '';
      $('[data-profile-review]', form).hidden = true;
      $('[data-profile-submit]', form).textContent = 'Review profile request';
      $('[data-profile-submit]', form).disabled = form.elements.reason.value.trim().length < 12;
    }
    setBusy(form, false);
  }
});

$('#profile-form')?.addEventListener('input', (event) => {
  if (!['device_name', 'reason'].includes(event.target.name)) return;
  const form = event.currentTarget;
  form.elements.review_token.value = '';
  $('[data-profile-review]', form).hidden = true;
  $('[data-profile-submit]', form).textContent = 'Review profile request';
  $('[data-profile-submit]', form).disabled = form.elements.reason.value.trim().length < 12
    || form.elements.reason.value.trim().length > 240;
});

$('#duplicate-form')?.addEventListener('submit', async (event) => {
  event.preventDefault();
  const form = event.currentTarget;
  const data = new FormData(form);
  const sourceId = data.get('source_id');
  setBusy(form, true);
  try {
    const payload = Object.fromEntries(data);
    delete payload.source_id;
    if (!data.get('review_token')) {
      const previewValues = { ...payload };
      delete previewValues.password;
      delete previewValues.key_passphrase;
      delete previewValues.review_token;
      setStatus(form, 'Checking the source account and reviewing copied access settings…');
      const previewResponse = await resultOrError(await api(`/api/users/${encodeURIComponent(sourceId)}/duplicate/preview`, { method: 'POST', body: previewValues }));
      const preview = await previewResponse.json();
      form.elements.review_token.value = preview.review_token || '';
      form.dataset.reviewReady = 'true';
      $('[data-create-review]', form).textContent = `Reviewed: ${preview.username} · ${preview.email} · ${preview.device} · ${preview.delivery} · copied ${preview.policy} policy, ${preview.dns_mode} DNS, ${preview.max_sessions} device limit, ${preview.rate_limit_kbps || 'unlimited'} Kbit/s, ${preview.quota_mb || 'no'} MB quota, ${preview.schedule || 'anytime'}, notifications ${preview.notifications ? 'on' : 'off'}, reason: ${preview.reason}, comment: ${preview.comment || 'none'}. Passwords and private-key passphrase are not included in the review.`;
      $('[data-create-review]', form).hidden = false;
      $('button[type="submit"]', form).textContent = 'Create reviewed account';
      setStatus(form, 'Review the details above, then choose Create reviewed account.');
      setBusy(form, false);
      return;
    }
    payload.review_token = data.get('review_token');
    setStatus(form, 'Creating separate access with the reviewed settings…');
    const response = await resultOrError(await api(`/api/users/${encodeURIComponent(sourceId)}/duplicate`, { method: 'POST', body: payload }));
    await downloadResponse(response, `${data.get('username')}.ovpn`);
    setStatus(form, 'User duplicated and profile downloaded.');
    toast(`User ${data.get('username')} created from ${$('[data-duplicate-source]', form).textContent}.`);
    setTimeout(() => location.reload(), 700);
  } catch (error) {
    setStatus(form, error.message, true);
    if (error.status === 409) {
      form.elements.review_token.value = '';
      delete form.dataset.reviewReady;
      $('[data-create-review]', form).hidden = true;
      $('button[type="submit"]', form).textContent = 'Review account';
    }
    setBusy(form, false);
  }
});

$('#duplicate-form')?.addEventListener('input', (event) => {
  if (!event.target.name || event.target.name === 'review_token' || event.target.name === 'source_id') return;
  const form = event.currentTarget;
  form.elements.review_token.value = '';
  delete form.dataset.reviewReady;
  $('[data-create-review]', form).hidden = true;
  $('button[type="submit"]', form).textContent = 'Review account';
});

$('#edit-form')?.addEventListener('submit', async (event) => {
  event.preventDefault();
  const form = event.currentTarget;
  const data = new FormData(form);
  const reviewToken = form.dataset.userReviewToken;
  if (!reviewToken) { setStatus(form, 'Preview this edit before applying it.', true); return; }
  setBusy(form, true);
  setStatus(form, 'Creating a RouterOS checkpoint and applying the reviewed changes…');
  try {
    const values = { email: data.get('email'), password: data.get('password'), comment: data.get('comment'), disabled: data.get('disabled') === 'on', policy: data.get('policy'), expiry: data.get('expiry'), max_sessions: data.get('max_sessions'), rate_limit_kbps: data.get('rate_limit_kbps'), quota_mb: data.get('quota_mb'), schedule: data.get('schedule'), dns_mode: data.get('dns_mode'), notifications: data.get('notifications') === 'on', reason: data.get('reason'), review_token: reviewToken };
    const response = await resultOrError(await api(`/api/users/${encodeURIComponent(data.get('user_id'))}`, { method: 'PATCH', body: values }));
    const outcome = await response.json();
    if (outcome.verification === 'partial') {
      const disconnected = Number(outcome.active_sessions_disconnected || 0);
      setStatus(form, `Other account settings were verified. RouterOS does not expose the password for read-back. ${disconnected} active VPN ${disconnected === 1 ? 'device was' : 'devices were'} disconnected.`);
      toast(`VPN user updated; ${disconnected} active VPN ${disconnected === 1 ? 'device was' : 'devices were'} disconnected.`);
    } else {
      setStatus(form, 'Changes applied and verified on RouterOS.');
      toast('VPN user updated and verified on RouterOS.');
    }
    form.elements.password.value = '';
    delete form.dataset.userReviewToken;
    form.closest('dialog')?.close();
    await pollStatus();
  } catch (error) {
    form.elements.password.value = '';
    delete form.dataset.userReviewToken;
    $('#edit-review').hidden = true;
    $('[type="submit"]', form).disabled = true;
    setStatus(form, error.message, true);
    setBusy(form, false);
  }
});

$('#edit-form')?.addEventListener('click', async (event) => {
  if (!event.target.closest('#edit-preview')) return;
  const form = $('#edit-form');
  const data = new FormData(form);
  const values = { email: data.get('email'), password: data.get('password'), comment: data.get('comment'), disabled: data.get('disabled') === 'on', policy: data.get('policy'), expiry: data.get('expiry'), max_sessions: data.get('max_sessions'), rate_limit_kbps: data.get('rate_limit_kbps'), quota_mb: data.get('quota_mb'), schedule: data.get('schedule'), dns_mode: data.get('dns_mode'), notifications: data.get('notifications') === 'on', reason: data.get('reason') };
  setStatus(form, 'Preparing a review-only preview…');
  try {
    if (values.password && !(await requestSensitiveActionStepUp('Verify your RouterOS password before changing this VPN user’s password.'))) {
      setStatus(form, 'Re-authentication is required before previewing a VPN password change.', true);
      return;
    }
    const response = await resultOrError(await api(`/api/users/${encodeURIComponent(data.get('user_id'))}/preview`, { method: 'POST', body: values }));
    const preview = await response.json();
    form.dataset.userReviewToken = preview.review_token;
    const review = $('#edit-review');
    const reviewedChanges = { email: preview.changes.email, comment: preview.changes.comment, disabled: preview.changes.disabled, ...preview.changes.controls };
    const sessionImpact = preview.changes.password_changed
      ? `; ${preview.changes.active_sessions_to_disconnect} active VPN ${preview.changes.active_sessions_to_disconnect === 1 ? 'device will' : 'devices will'} be disconnected`
      : '';
    review.textContent = `Review for ${preview.username}: ${JSON.stringify(reviewedChanges)}; password ${preview.changes.password_changed ? 'will change (value hidden)' : 'unchanged'}${sessionImpact}; reason: ${preview.reason}`;
    review.hidden = false;
    $('[type="submit"]', form).disabled = false;
    setStatus(form, 'Review the summary, then apply the edit. Any field change clears this preview.');
  } catch (error) { setStatus(form, error.message, true); }
});

$('#edit-form')?.addEventListener('input', (event) => {
  if (!event.target.matches('[name="user_id"]')) {
    delete event.currentTarget.dataset.userReviewToken;
    $('#edit-review').hidden = true;
    $('[type="submit"]', event.currentTarget).disabled = true;
  }
});

$('#template-form')?.addEventListener('submit', async (event) => {
  event.preventDefault();
  const form = event.currentTarget;
  const values = Object.fromEntries(new FormData(form));
  values.notifications = form.notifications.checked;
  setBusy(form, true);
  setStatus(form, 'Saving the reusable policy…');
  try {
    const response = await resultOrError(await api('/api/policy-templates', { method: 'POST', body: values }));
    const payload = await response.json();
    setStatus(form, 'Template saved.');
    toast(`${payload.template.name} is ready to preview and apply.`);
    setTimeout(() => location.reload(), 450);
  } catch (error) { setStatus(form, error.message, true); setBusy(form, false); }
});

function selectedTemplateUsers(form) {
  return $$('input[name="user_ids"]:checked', form).map((input) => input.value);
}

function showTemplatePreview(form, payload) {
  const preview = $('[data-template-preview]', form);
  const affected = payload.users.filter((user) => user.changes.length);
  const safe = (value) => String(value).replace(/[&<>"']/g, (character) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[character]));
  preview.innerHTML = `<strong>${safe(payload.template.name)} preview</strong><small>${affected.length} of ${payload.users.length} selected user(s) will change. Reason: ${safe(payload.reason)}.</small><ul>${payload.users.map((user) => `<li><b>${safe(user.username)}</b><span>${user.changes.length ? safe(user.changes.join(', ')) : 'Already matches'}</span></li>`).join('')}</ul>`;
  preview.hidden = false;
  form.dataset.policyReviewToken = payload.review_token || '';
  $('[data-template-apply-button]', form).disabled = false;
}

function clearTemplatePreview(form) {
  form.dataset.policyReviewToken = '';
  const preview = $('[data-template-preview]', form);
  if (preview) preview.hidden = true;
  $('[data-template-apply-button]', form).disabled = true;
}

$('[data-template-apply]')?.addEventListener('change', (event) => {
  clearTemplatePreview(event.currentTarget);
});

$('[data-template-preview-button]')?.addEventListener('click', async () => {
  const form = $('[data-template-apply]');
  const templateId = form.template_id.value;
  const userIds = selectedTemplateUsers(form);
  if (!templateId || !userIds.length) {
    setStatus(form, 'Choose a template and at least one VPN user first.', true);
    return;
  }
  setBusy(form, true);
  setStatus(form, 'Comparing selected users with the template…');
  try {
    const response = await resultOrError(await api(`/api/policy-templates/${encodeURIComponent(templateId)}/preview`, { method: 'POST', body: { user_ids: userIds, reason: form.elements.reason.value } }));
    showTemplatePreview(form, await response.json());
    setStatus(form, 'Review the list, then apply if it is correct.');
  } catch (error) { setStatus(form, error.message, true); }
  finally { setBusy(form, false); }
});

$('[data-template-apply]')?.addEventListener('submit', async (event) => {
  event.preventDefault();
  const form = event.currentTarget;
  const templateId = form.template_id.value;
  const userIds = selectedTemplateUsers(form);
  if (!templateId || !userIds.length || $('[data-template-apply-button]', form).disabled) return;
  setBusy(form, true);
  setStatus(form, 'Creating a RouterOS checkpoint and applying the reviewed policy…');
  try {
    const response = await resultOrError(await api(`/api/policy-templates/${encodeURIComponent(templateId)}/apply`, { method: 'POST', body: { user_ids: userIds, reason: form.elements.reason.value, review_token: form.dataset.policyReviewToken || '' } }));
    const payload = await response.json();
    clearTemplatePreview(form);
    setStatus(form, `Applied to ${payload.selected} selected user(s).`);
    toast('Policy template applied and recorded in Change History.');
    setTimeout(() => location.reload(), 700);
  } catch (error) { clearTemplatePreview(form); setStatus(form, error.message, true); setBusy(form, false); }
});

$('[data-template-apply]')?.addEventListener('input', (event) => {
  if (event.target.matches('[name="reason"]')) clearTemplatePreview(event.currentTarget);
});

$('#terminate-form')?.addEventListener('submit', async (event) => {
  event.preventDefault();
  const form = event.currentTarget;
  const data = new FormData(form);
  const sessionId = data.get('session_id');
  const attempt = { sessionId: String(sessionId || ''), observedInactive: false };
  terminationAttempt = attempt;
  setBusy(form, true);
  setStatus(form, 'Disconnecting the device…');
  try {
    await resultOrError(await api(`/api/sessions/${encodeURIComponent(sessionId)}`, { method: 'DELETE', body: { confirmation: data.get('confirmation'), reason: data.get('reason'), review_token: data.get('review_token') } }));
    if (attempt.observedInactive) return;
    completeQueuedSessionReview(String(sessionId || ''));
    setStatus(form, 'Session terminated.');
    toast('OpenVPN session terminated.');
    setTimeout(() => { getDialog('terminate-dialog').close(); pollStatus(); }, 450);
  } catch (error) {
    if (attempt.observedInactive) return;
    form.review_token.value = '';
    $('button[type="submit"]', form).disabled = true;
    setStatus(form, error.message, true);
    setBusy(form, false);
  }
});

$('#terminate-form')?.addEventListener('input', (event) => {
  if (event.target.matches('[name="reason"], [name="confirmation"]')) {
    const form = event.currentTarget;
    form.elements.review_token.value = '';
    $('button[type="submit"]', form).disabled = true;
  }
});

$('[data-terminate-review]')?.addEventListener('click', async (event) => {
  const button = event.currentTarget;
  const form = button.closest('#terminate-form');
  if (!form.reportValidity()) return;
  const data = new FormData(form);
  button.disabled = true;
  setStatus(form, 'Checking the live session and binding your reason to this review…');
  try {
    const response = await resultOrError(await api(`/api/sessions/${encodeURIComponent(data.get('session_id'))}/preview`, {
      method: 'POST', body: { reason: data.get('reason') },
    }));
    const review = await response.json();
    form.elements.review_token.value = review.review_token || '';
    setStatus(form, `${review.username}: disconnect this active VPN session? Reason: ${review.reason}. It may reconnect while the account remains enabled.`);
    $('button[type="submit"]', form).disabled = !review.review_token;
  } catch (error) {
    form.elements.review_token.value = '';
    $('button[type="submit"]', form).disabled = true;
    setStatus(form, error.message, true);
  } finally {
    button.disabled = false;
  }
});

$('#revoke-device-form')?.addEventListener('input', (event) => {
  const form = event.currentTarget;
  if (event.target.matches('[name="reason"], [name="confirmation"]')) {
    form.elements.review_token.value = '';
    updateRevokeApplyAvailability(form);
    $('[data-revoke-summary]', form).hidden = true;
    $('[data-revoke-review]', form).hidden = false;
  }
});

$('[data-revoke-review]')?.addEventListener('click', async (event) => {
  const button = event.currentTarget;
  const form = button.closest('#revoke-device-form');
  if (!form.reportValidity()) return;
  const data = new FormData(form);
  setBusy(form, true);
  setStatus(form, 'Checking the certificate and preparing a review…');
  try {
    const route = form.dataset.revokeKind === 'legacy' ? 'profile-migrations' : 'devices';
    const response = await resultOrError(await api(`/api/${route}/${encodeURIComponent(data.get('device_id'))}/revoke/preview`, {
      method: 'POST', body: { reason: data.get('reason'), confirmation: data.get('confirmation') },
    }));
    const preview = await response.json();
    form.elements.review_token.value = preview.review_token || '';
    const activeSessionSummary = Number.isInteger(preview.active_sessions_for_user)
      ? `${preview.active_sessions_for_user} active session(s) exist for this user`
      : 'Active sessions could not be checked';
    $('[data-revoke-preview-text]', form).textContent = `${preview.device} for ${preview.vpn_user}; certificate ${preview.certificate} is active on RouterOS. Reason: ${data.get('reason')}. ${activeSessionSummary} (${preview.active_sessions_scope}). ${preview.effect}.`;
    $('[data-revoke-summary]', form).hidden = false;
    $('[data-revoke-review]', form).hidden = true;
    $('[data-revoke-apply]', form).disabled = !preview.review_token;
    setStatus(form, 'Review the verified target and impact, then confirm revocation.');
  } catch (error) {
    form.elements.review_token.value = '';
    $('[data-revoke-apply]', form).disabled = true;
    setStatus(form, error.message, true);
  } finally {
    setBusy(form, false);
    updateRevokeApplyAvailability(form);
    $('[data-revoke-review]', form).disabled = false;
  }
});

$('#revoke-device-form')?.addEventListener('submit', async (event) => {
  event.preventDefault();
  const form = event.currentTarget;
  const data = new FormData(form);
  const deviceId = data.get('device_id');
  const route = form.dataset.revokeKind === 'legacy' ? 'profile-migrations' : 'devices';
  if (!data.get('review_token')) {
    event.preventDefault();
    setStatus(form, 'Review the current RouterOS certificate state before applying revocation.', true);
    return;
  }
  setBusy(form, true);
  setStatus(form, 'Revoking the device certificate…');
  try {
    const result = await resultOrError(await api(`/api/${route}/${encodeURIComponent(deviceId)}/revoke`, {
      method: 'POST', body: {
        confirmation: data.get('confirmation'), reason: data.get('reason'),
        review_token: data.get('review_token'),
      },
    }));
    const payload = await result.json();
    setStatus(form, 'Device revoked.');
    toast(`${payload.device || 'Device'} revoked and recorded in Change History.`);
    setTimeout(() => location.reload(), 700);
  } catch (error) {
    setStatus(form, error.message, true);
    setBusy(form, false);
  }
});

$('#suspend-form')?.addEventListener('submit', async (event) => {
  event.preventDefault();
  const form = event.currentTarget;
  const data = new FormData(form);
  const userId = data.get('user_id');
  setBusy(form, true);
  setStatus(form, 'Suspending access and checking live sessions…');
  try {
    const response = await resultOrError(await api(`/api/users/${encodeURIComponent(userId)}/suspend`, { method: 'POST', body: { confirmation: data.get('confirmation'), reason: data.get('reason'), review_token: data.get('review_token') } }));
    const result = await response.json();
    const verification = result.remaining === null
      ? ' Access is blocked; live-session verification was unavailable.'
      : ` ${result.disconnected} session${result.disconnected === 1 ? '' : 's'} disconnected.`;
    setStatus(form, `Access suspended.${verification}`);
    toast(`VPN access suspended.${verification}`);
    setTimeout(() => location.reload(), 700);
  } catch (error) {
    setStatus(form, error.message, true);
    if (error.status === 409) {
      form.elements.review_token.value = '';
      $('[data-suspend-impact]', form).textContent = 'Account or sessions changed. Close and reopen this review to refresh the impact.';
      $('button[type="submit"]', form).disabled = true;
    }
    setBusy(form, false);
  }
});

$('#suspend-form')?.addEventListener('input', (event) => {
  const form = event.currentTarget;
  if (event.target.matches('[name="reason"]')) form.elements.review_token.value = '';
  const reasonValid = form.elements.reason.value.trim().length >= 12;
  const confirmationValid = form.elements.confirmation.value.trim() === form.dataset.suspendUsername;
  $('[data-suspend-review]', form).disabled = !reasonValid;
  $('button[type="submit"]', form).disabled = !form.elements.review_token.value || !confirmationValid;
});

$('[data-suspend-review]')?.addEventListener('click', async (event) => {
  const button = event.currentTarget;
  const form = button.closest('#suspend-form');
  const reason = form.elements.reason.value.trim();
  if (reason.length < 12 || reason.length > 240) return;
  button.disabled = true;
  form.elements.review_token.value = '';
  $('button[type="submit"]', form).disabled = true;
  const impact = $('[data-suspend-impact]', form);
  impact.textContent = 'Checking the account and binding the reason to this suspension review…';
  try {
    const response = await resultOrError(await api(`/api/users/${encodeURIComponent(form.elements.user_id.value)}/suspend/preview`, {
      method: 'POST', body: { reason },
    }));
    const preview = await response.json();
    if (form.elements.reason.value.trim() !== reason) {
      impact.textContent = 'The reason changed while the review was loading. Review the current reason again.';
      return;
    }
    form.elements.review_token.value = preview.review_token || '';
    impact.textContent = `${preview.user}: ${preview.active_sessions} active VPN session${preview.active_sessions === 1 ? '' : 's'} will be disconnected. ${preview.effect} Reason: ${preview.reason}.`;
    $('button[type="submit"]', form).disabled = !preview.review_token || form.elements.confirmation.value.trim() !== preview.user;
  } catch (error) {
    impact.textContent = `${error.message} Suspension is unavailable until the impact can be reviewed.`;
  } finally {
    button.disabled = form.elements.reason.value.trim().length < 12;
  }
});

$('#delete-form')?.addEventListener('submit', async (event) => {
  event.preventDefault();
  const form = event.currentTarget;
  const data = new FormData(form);
  const userId = data.get('user_id');
  setBusy(form, true);
  setStatus(form, 'Removing access and its managed device records…');
  try {
    await resultOrError(await api(`/api/users/${encodeURIComponent(userId)}`, { method: 'DELETE', body: { confirmation: data.get('confirmation'), reason: data.get('reason'), review_token: data.get('review_token') } }));
    setStatus(form, 'Access removed.');
    toast('VPN user and managed access removed.');
    setTimeout(() => location.reload(), 500);
  } catch (error) {
    form.review_token.value = '';
    $('button[type="submit"]', form).disabled = true;
    setStatus(form, `${error.message} The review has expired or been consumed; close and reopen the dialog to inspect current state.`, true);
    setBusy(form, false);
    $('button[type="submit"]', form).disabled = true;
  }
});

$('#delete-form')?.addEventListener('input', (event) => {
  const form = event.currentTarget;
  if (event.target.matches('[name="reason"]')) form.elements.review_token.value = '';
  const reasonValid = form.elements.reason.value.trim().length >= 12;
  const confirmationValid = form.elements.confirmation.value.trim() === form.dataset.deleteUsername;
  $('[data-delete-review]', form).disabled = !reasonValid;
  $('button[type="submit"]', form).disabled = !form.elements.review_token.value || !confirmationValid;
});

$('[data-delete-review]')?.addEventListener('click', async (event) => {
  const button = event.currentTarget;
  const form = button.closest('#delete-form');
  const reason = form.elements.reason.value.trim();
  if (reason.length < 12 || reason.length > 240) {
    form.elements.reason.reportValidity();
    return;
  }
  button.disabled = true;
  form.elements.review_token.value = '';
  $('button[type="submit"]', form).disabled = true;
  setStatus(form, 'Checking the account and binding the reason to this deletion review…');
  try {
    const response = await resultOrError(await api(`/api/users/${encodeURIComponent(form.elements.user_id.value)}/delete/preview`, {
      method: 'POST', body: { reason },
    }));
    const review = await response.json();
    if (form.elements.reason.value.trim() !== reason) {
      setStatus(form, 'The reason changed while the review was loading. Review the current reason again.', true);
      return;
    }
    form.elements.review_token.value = review.review_token || '';
    setStatus(form, `${review.username}: removal will disable the account, disconnect ${review.active_sessions} active tunnel${review.active_sessions === 1 ? '' : 's'}, revoke ${review.managed_devices} managed device certificate${review.managed_devices === 1 ? '' : 's'}, then remove VPN access. Reason: ${review.reason}.`);
    $('button[type="submit"]', form).disabled = !review.review_token || form.elements.confirmation.value.trim() !== review.username;
  } catch (error) {
    setStatus(form, `${error.message} Deletion is unavailable until the current impact can be reviewed.`, true);
  } finally {
    button.disabled = form.elements.reason.value.trim().length < 12;
  }
});

async function runSetupPreflight() {
  const list = $('[data-setup-checks]');
  if (!list) return;
  list.innerHTML = '<li><i></i><span>Checking the connected router without making changes…</span></li>';
  try {
    const response = await resultOrError(await api('/api/setup-preflight'));
    const result = await response.json();
    const labels = { pass: 'Ready', fail: 'Needs attention', manual: 'Manual gate' };
    list.replaceChildren(...result.checks.map((check) => {
      const item = document.createElement('li');
      item.className = `setup-check ${check.status}`;
      item.innerHTML = '<i></i><span><strong></strong><small></small></span>';
      $('strong', item).textContent = `${labels[check.status] || 'Unknown'} · ${check.name}`;
      $('small', item).textContent = check.status === 'manual'
        ? check.detail || 'Confirm this in WinBox before applying any reviewed plan.'
        : (check.detail || `RouterOS ${result.router.version} · ${result.router.architecture}`);
      return item;
    }));
  } catch (error) {
    list.innerHTML = '<li class="setup-check fail"><i></i><span><strong>Preflight unavailable</strong><small></small></span></li>';
    $('small', list).textContent = error.message;
  }
}

function postInstallActions(checks) {
  const failed = checks.filter((check) => check.status === 'fail');
  const manual = checks.filter((check) => check.status === 'manual');
  if (failed.length) {
    return [
      `Resolve the failed checks: ${failed.map((check) => check.name).join(', ')}.`,
      'Run post-install verification again before creating or distributing a VPN profile.',
      'Keep the current production image pinned; do not promote a candidate with failed checks.',
    ];
  }
  if (manual.length) {
    return [
      `Review the manual gates: ${manual.map((check) => check.name).join(', ')}.`,
      'Record a redacted canary result before promoting an immutable candidate.',
      'Keep RouterOS REST private and use the router-local controller for canary-to-production promotion.',
    ];
  }
  return [
    'Record the immutable image revision and this passing verification result.',
    'Run the redacted canary acceptance checklist before production promotion.',
    'Let the router-local controller promote only the validated immutable candidate.',
  ];
}

async function runPostInstallVerification() {
  const list = $('[data-post-install-checks]');
  const summary = $('[data-post-install-summary]');
  const next = $('[data-post-install-next]');
  if (!list || !summary || !next) return;
  list.innerHTML = '<li><i></i><span>Verifying the connected router without making changes…</span></li>';
  summary.hidden = true;
  next.hidden = true;
  try {
    const response = await resultOrError(await api('/api/setup-preflight'));
    const result = await response.json();
    const failed = result.checks.filter((check) => check.status === 'fail');
    const manual = result.checks.filter((check) => check.status === 'manual');
    const passed = result.checks.filter((check) => check.status === 'pass');
    const state = failed.length ? 'fail' : (manual.length ? 'manual' : 'pass');
    const headings = { pass: 'Ready for canary acceptance', manual: 'Review required before promotion', fail: 'Not ready for promotion' };
    const details = {
      pass: `${passed.length} checks passed. Record the result before promoting an immutable candidate.`,
      manual: `${passed.length} checks passed; ${manual.length} manual gate${manual.length === 1 ? '' : 's'} remain.`,
      fail: `${failed.length} failed check${failed.length === 1 ? '' : 's'} must be resolved before promotion.`,
    };
    summary.className = `post-install-summary ${state}`;
    $('strong', summary).textContent = headings[state];
    $('small', summary).textContent = details[state];
    summary.hidden = false;
    const labels = { pass: 'Ready', fail: 'Needs attention', manual: 'Manual gate' };
    list.replaceChildren(...result.checks.map((check) => {
      const item = document.createElement('li');
      item.className = `setup-check ${check.status}`;
      item.innerHTML = '<i></i><span><strong></strong><small></small></span>';
      $('strong', item).textContent = `${labels[check.status] || 'Unknown'} · ${check.name}`;
      $('small', item).textContent = check.detail || 'No further detail was returned.';
      return item;
    }));
    const actions = postInstallActions(result.checks);
    $('[data-post-install-actions]', next).replaceChildren(...actions.map((action) => {
      const item = document.createElement('li');
      item.textContent = action;
      return item;
    }));
    next.hidden = false;
  } catch (error) {
    summary.className = 'post-install-summary fail';
    $('strong', summary).textContent = 'Verification unavailable';
    $('small', summary).textContent = error.message;
    summary.hidden = false;
    list.innerHTML = '<li class="setup-check fail"><i></i><span><strong>Verification unavailable</strong><small></small></span></li>';
    $('small', list).textContent = error.message;
  }
}

$('[data-setup-preflight]')?.addEventListener('click', runSetupPreflight);
$('[data-post-install-verify]')?.addEventListener('click', runPostInstallVerification);
$('[data-copy-post-install]')?.addEventListener('click', async () => {
  const summary = $('[data-post-install-summary] strong')?.textContent || '';
  const actions = $$('[data-post-install-actions] li').map((item) => `- ${item.textContent}`).join('\n');
  if (!summary || !actions) return;
  try { await copyText(`${summary}\n\n${actions}`); toast('Safe next steps copied. No router configuration was included.'); }
  catch (_) { toast('Could not copy the next steps automatically.', 'error'); }
});
$('[data-service-health-refresh]')?.addEventListener('click', refreshServiceHealth);

let verifiedBackupArchive = '';
$('[data-backup-verify]')?.addEventListener('submit', async (event) => {
  event.preventDefault();
  const form = event.currentTarget;
  const file = $('input[type="file"]', form)?.files?.[0];
  if (!file) return;
  setBusy(form, true);
  setStatus(form, 'Checking archive structure and checksum…');
  try {
    const encoded = await new Promise((resolve, reject) => {
      const reader = new FileReader();
      reader.onload = () => resolve(String(reader.result).split(',', 2)[1] || '');
      reader.onerror = () => reject(new Error('Could not read the backup file.'));
      reader.readAsDataURL(file);
    });
    verifiedBackupArchive = encoded;
    const response = await resultOrError(await api('/api/backups/validate', { method: 'POST', body: { archive_base64: encoded } }));
    const result = await response.json();
    setStatus(form, `${result.message} (${result.metadata_bytes} bytes of metadata).`);
    $('[data-backup-plan]', form).disabled = false;
    toast('Backup verified without changing dashboard data.');
  } catch (error) { setStatus(form, error.message, true); }
  finally { setBusy(form, false); }
});

$('[data-backup-plan]')?.addEventListener('click', async (event) => {
  const form = event.currentTarget.closest('[data-backup-verify]');
  const output = $('[data-backup-plan-output]', form);
  if (!verifiedBackupArchive) return;
  event.currentTarget.disabled = true;
  try {
    const response = await resultOrError(await api('/api/backups/restore-plan', { method: 'POST', body: { archive_base64: verifiedBackupArchive } }));
    const result = await response.json();
    output.textContent = `Review-only restore plan\n\n${result.message}\n\n${result.steps.map((step, index) => `${index + 1}. ${step}`).join('\n')}\n\nMetadata: ${result.summary.users} user record(s), ${result.metadata_bytes} bytes\nSHA-256: ${result.metadata_sha256}`;
    output.hidden = false;
  } catch (error) { setStatus(form, error.message, true); event.currentTarget.disabled = false; }
});

$('[data-setup-plan]')?.addEventListener('submit', async (event) => {
  event.preventDefault();
  const form = event.currentTarget;
  const values = Object.fromEntries(new FormData(form));
  setBusy(form, true);
  setStatus(form, 'Validating inputs and generating a review-only plan…');
  try {
    const response = await resultOrError(await api('/api/setup-plan', { method: 'POST', body: values }));
    const result = await response.json();
    const output = $('[data-setup-output]');
    $('[data-setup-plan-output]', output).textContent = result.plan;
    output.hidden = false;
    setStatus(form, 'Plan generated. Review every placeholder before any manual apply.');
  } catch (error) {
    setStatus(form, error.message, true);
  } finally {
    setBusy(form, false);
  }
});

$('[data-foundation-plan]')?.addEventListener('submit', async (event) => {
  event.preventDefault();
  const form = event.currentTarget;
  const values = Object.fromEntries(new FormData(form));
  setBusy(form, true);
  setStatus(form, 'Checking for existing OpenVPN objects and generating a review-only foundation plan…');
  try {
    const response = await resultOrError(await api('/api/openvpn-foundation-plan', { method: 'POST', body: values }));
    const result = await response.json();
    const output = $('[data-setup-output]');
    $('[data-setup-plan-output]', output).textContent = result.plan;
    output.hidden = false;
    setStatus(form, 'Foundation plan generated. It does not modify RouterOS; review and apply only in a maintenance window.');
  } catch (error) {
    setStatus(form, error.message, true);
  } finally {
    setBusy(form, false);
  }
});

$('[data-copy-setup]')?.addEventListener('click', async () => {
  const plan = $('[data-setup-plan-output]')?.textContent || '';
  if (!plan) return;
  try { await copyText(plan); toast('Review plan copied. It contains no credentials or secrets.'); }
  catch (_) { toast('Could not copy the plan automatically.', 'error'); }
});

function renderAdminSessions(payload) {
  const body = $('[data-admin-session-list]');
  if (!body) return;
  const sessions = Array.isArray(payload.sessions) ? payload.sessions : [];
  const currentSession = sessions.find((item) => item.current);
  const currentUsername = String(currentSession?.username || '').toLowerCase();
  const accountsWithRevokeAction = new Set();
  const ownOtherCount = currentSession
    ? sessions.filter((item) => !item.current
      && String(item.username || '').toLowerCase() === String(currentSession.username || '').toLowerCase()).length
    : 0;
  const ownSessionCount = $('[data-own-session-count]');
  if (ownSessionCount) {
    ownSessionCount.textContent = `${ownOtherCount} other dashboard session${ownOtherCount === 1 ? '' : 's'} for your RouterOS account. This leaves the current login and every VPN tunnel active.`;
  }
  body.replaceChildren(...(sessions.length ? sessions.map((item) => {
    const row = node('tr');
    row.dataset.adminSessionRow = '';
    row.dataset.sessionId = item.id || '';
    const identity = node('td');
    identity.append(node('strong', '', item.username || 'unknown'), node('small', '', String(item.role || 'read_only').replace(/_/g, ' ')));
    const source = node('td');
    source.append(node('span', '', item.source_address || 'unknown'), node('small', '', item.auth_method || 'routeros'));
    const activity = node('td');
    activity.append(node('time', '', formatObservationTime(item.created_at)), node('small', '', `Last activity ${formatObservationTime(item.last_seen)}`));
    const expiry = node('td');
    expiry.append(node('span', '', `${Math.floor((Number(item.idle_remaining) || 0) / 60)}m idle remaining`), node('small', '', `${Math.floor((Number(item.absolute_remaining) || 0) / 3600)}h absolute remaining`));
    const action = node('td');
    if (item.current) action.append(node('span', 'posture-badge healthy', 'Current session'));
    else if ($('.winbox-shell')?.dataset.canManageSessions === 'true') {
      const revoke = node('button', 'table-action danger', 'Revoke');
      revoke.type = 'button';
      revoke.dataset.adminSessionRevoke = '';
      revoke.dataset.sessionId = item.id || '';
      const actionGroup = node('div', 'table-action-group');
      actionGroup.append(revoke);
      const username = String(item.username || '');
      const accountKey = username.toLowerCase();
      if (
        item.auth_method === 'routeros'
        && accountKey
        && accountKey !== currentUsername
        && !accountsWithRevokeAction.has(accountKey)
      ) {
        const revokeAccount = node('button', 'table-action danger', 'End all');
        revokeAccount.type = 'button';
        revokeAccount.dataset.adminAccountRevoke = '';
        revokeAccount.dataset.username = username;
        revokeAccount.setAttribute('aria-label', 'End all dashboard sessions for ' + username);
        revokeAccount.title = 'End all dashboard sessions for ' + username;
        actionGroup.append(revokeAccount);
        accountsWithRevokeAction.add(accountKey);
      }
      action.append(actionGroup);
    } else action.append(node('span', 'muted-label', 'Read-only'));
    row.append(identity, source, activity, expiry, action);
    return row;
  }) : [(() => { const row = node('tr'); row.append(node('td', 'table-empty', 'No active administrator sessions.')); $('td', row).setAttribute('colspan', '5'); return row; })()]));
  const count = $('[data-admin-session-count]');
  if (count) count.textContent = `${sessions.length} active`;
  const idle = $('[data-session-idle-timeout]');
  if (idle && payload.idle_timeout_seconds) idle.textContent = `${Math.floor(payload.idle_timeout_seconds / 60)} minutes`;
  const absolute = $('[data-session-absolute-timeout]');
  if (absolute && payload.absolute_timeout_seconds) absolute.textContent = `${Math.floor(payload.absolute_timeout_seconds / 3600)} hours`;
}

async function loadAdminSessions() {
  if (!$('[data-admin-session-list]')) return;
  try {
    const response = await resultOrError(await api('/api/admin/sessions'));
    renderAdminSessions(await response.json());
  } catch (error) { toast(error.message, 'error'); }
}

$('#admin-session-reauth-form')?.addEventListener('submit', async (event) => {
  event.preventDefault();
  const form = event.currentTarget;
  const password = form.elements.password.value;
  const sessionId = form.dataset.sessionId || '';
  const revokeOthers = form.dataset.revokeOthers === 'true';
  const revokeAccount = form.dataset.revokeAccount || '';
  const confirmation = form.elements.confirmation.value;
  if ((!sessionId && !revokeOthers && !revokeAccount) || !password) return;
  setBusy(form, true);
  setStatus(form, revokeAccount
    ? 'Verifying your RouterOS sign-in before ending dashboard sessions for ' + revokeAccount + '…'
    : revokeOthers
      ? 'Verifying your RouterOS sign-in before ending other dashboard sessions…'
      : 'Verifying your RouterOS sign-in before revoking the selected dashboard session…');
  try {
    const response = await resultOrError(await api(revokeAccount
      ? '/api/admin/sessions/revoke-account'
      : revokeOthers
        ? '/api/auth/sessions/revoke-others'
        : '/api/admin/sessions/' + encodeURIComponent(sessionId), {
      method: sessionId ? 'DELETE' : 'POST',
      body: revokeAccount
        ? { username: revokeAccount, password, confirmation }
        : revokeOthers ? { password, confirmation } : { password },
    }));
    const result = await response.json();
    form.reset();
    delete form.dataset.sessionId;
    delete form.dataset.revokeOthers;
    delete form.dataset.revokeAccount;
    form.closest('dialog')?.close();
    toast(revokeAccount
      ? result.outcome === 'pending'
        ? result.audit_status === 'incomplete'
          ? 'Sign-out is queued and dashboard access is blocked while cleanup retries; its audit update could not be saved.'
          : 'Sign-out is queued. Dashboard access is blocked while cleanup retries.'
        : 'All dashboard sessions for ' + revokeAccount + ' were signed out.'
      : revokeOthers ? 'Your other dashboard sessions were signed out.' : 'Administrator session revoked.');
    loadAdminSessions();
  } catch (error) {
    form.elements.password.value = '';
    setStatus(form, error.message, true);
    form.elements.password.focus();
  } finally {
    setBusy(form, false);
  }
});

$('#session-reauthenticate-form')?.addEventListener('submit', async (event) => {
  event.preventDefault();
  const form = event.currentTarget;
  const password = form.elements.password.value;
  if (!password) return;
  let finishReauthentication;
  const reauthentication = new Promise((resolve) => { finishReauthentication = resolve; });
  sessionReauthentication = reauthentication;
  setBusy(form, true);
  setStatus(form, 'Verifying your RouterOS account and rotating this dashboard session…');
  try {
    const response = await resultOrError(await api('/api/auth/reauthenticate', {
      method: 'POST',
      body: { password },
      preserveSessionOnUnauthorized: true,
    }));
    const payload = await response.json();
    if (payload.ok !== true || typeof payload.csrf_token !== 'string' || !payload.csrf_token) {
      throw new Error('The dashboard session could not be refreshed.');
    }
    csrf = payload.csrf_token;
    const csrfMeta = document.querySelector('meta[name="csrf-token"]');
    if (csrfMeta) csrfMeta.content = csrf;
    finishReauthentication(true);
    finishSensitiveActionStepUp(true);
    form.closest('dialog')?.close();
    toast('Dashboard session re-authenticated.');
  } catch (error) {
    finishReauthentication(false);
    setStatus(form, error.message, true);
    form.elements.password.focus();
  } finally {
    finishReauthentication(false);
    if (sessionReauthentication === reauthentication) sessionReauthentication = null;
    form.elements.password.value = '';
    setBusy(form, false);
  }
});

async function loadApiTokens() {
  const body = $('[data-token-list]');
  if (!body) return;
  try {
    const response = await resultOrError(await api('/api/admin/api-tokens'));
    const payload = await response.json();
    const tokens = Array.isArray(payload.tokens) ? payload.tokens : [];
    body.replaceChildren(...(tokens.length ? tokens.map((item) => {
      const row = node('tr');
      row.dataset.tokenId = item.id || '';
      const action = node('button', 'table-action danger', 'Revoke');
      action.type = 'button';
      action.dataset.apiTokenRevoke = '';
      action.dataset.tokenId = item.id || '';
      row.append(node('td', '', item.label || 'Unnamed token'), node('td', 'mono-value', (item.capabilities || []).join(', ')), node('td', '', item.expires_at ? formatObservationTime(item.expires_at) : 'Never'), node('td', '', ''));
      $('td:last-child', row).append(action);
      return row;
    }) : [(() => { const row = node('tr'); const cell = node('td', 'table-empty', 'No scoped API tokens.'); cell.setAttribute('colspan', '4'); row.append(cell); return row; })()]));
  } catch (error) { toast(error.message, 'error'); }
}

document.addEventListener('click', async (event) => {
  const button = event.target.closest('button');
  if (!button) return;
  if (button.matches('[data-admin-session-refresh]')) {
    button.disabled = true;
    try { await loadAdminSessions(); } finally { button.disabled = false; }
  } else if (button.matches('[data-api-token-revoke]')) {
    if (!window.confirm('Revoke this API token? Automation using it will stop immediately.')) return;
    button.disabled = true;
    try {
      if (!(await requestSensitiveActionStepUp('Verify your RouterOS password before revoking this API token.'))) {
        button.disabled = false;
        return;
      }
      await resultOrError(await api(`/api/admin/api-tokens/${encodeURIComponent(button.dataset.tokenId || '')}`, { method: 'DELETE' }));
      toast('API token revoked.');
      loadApiTokens();
    } catch (error) { toast(error.message, 'error'); button.disabled = false; }
  } else if (button.matches('[data-copy-created-token]')) {
    try { await copyText($('[data-created-token]')?.textContent || ''); toast('API token copied.'); }
    catch (_) { toast('Could not copy the token.', 'error'); }
  }
});

$('[data-token-form]')?.addEventListener('submit', async (event) => {
  event.preventDefault();
  const form = event.currentTarget;
  const values = Object.fromEntries(new FormData(form));
  values.scopes = $$('select[name="scopes"] option:checked', form).map((option) => option.value);
  setBusy(form, true);
  try {
    if (!(await requestSensitiveActionStepUp('Verify your RouterOS password before creating this scoped API token.'))) {
      setStatus(form, 'Token creation cancelled.');
      return;
    }
    setStatus(form, 'Creating a scoped token…');
    const response = await resultOrError(await api('/api/admin/api-tokens', { method: 'POST', body: values }));
    const payload = await response.json();
    $('[data-created-token]').textContent = payload.token;
    $('[data-token-result]').hidden = false;
    setStatus(form, 'Token created. Copy it now; it will not be shown again.');
    loadApiTokens();
  } catch (error) { setStatus(form, error.message, true); }
  finally { setBusy(form, false); }
});

$('[data-profile-diagnostics]')?.addEventListener('submit', async (event) => {
  event.preventDefault();
  const form = event.currentTarget;
  const file = $('input[type="file"]', form)?.files?.[0];
  if (!file) return;
  setBusy(form, true);
  setStatus(form, 'Inspecting the profile in memory…');
  try {
    const profile = await file.text();
    const response = await resultOrError(await api('/api/profile/diagnose', { method: 'POST', body: { profile } }));
    const payload = await response.json();
    const output = $('[data-diagnostic-result]', form);
    output.replaceChildren(node('strong', '', `${payload.status === 'pass' ? 'Profile looks complete' : payload.status === 'warning' ? 'Review recommended' : 'Profile needs attention'}`), node('small', '', `${payload.summary.errors} error(s) · ${payload.summary.warnings} warning(s)`), ...payload.checks.map((check) => node('p', `diagnostic-${check.status}`, `${check.status.toUpperCase()} · ${check.message}`)));
    output.hidden = false;
    setStatus(form, 'Diagnostics complete. No profile data was stored.');
  } catch (error) { setStatus(form, error.message, true); }
  finally { setBusy(form, false); }
});

$$('[data-theme-choice]').forEach((choice) => {
  choice.addEventListener('click', () => {
    applyTheme(choice.dataset.themeChoice, true);
    choice.closest('.theme-menu')?.removeAttribute('open');
    toast(`${choice.querySelector('strong')?.textContent || 'Theme'} appearance enabled.`);
  });
});

const systemThemeQuery = window.matchMedia?.('(prefers-color-scheme: light)');
systemThemeQuery?.addEventListener?.('change', () => {
  if (document.documentElement.dataset.theme === 'system') applyTheme('system');
});

document.addEventListener('click', (event) => {
  if (!event.target.closest('.action-menu')) $$('.action-menu[open]').forEach((item) => item.removeAttribute('open'));
  if (!event.target.closest('.theme-menu')) $$('.theme-menu[open]').forEach((item) => item.removeAttribute('open'));
});
document.addEventListener('visibilitychange', () => {
  if (document.hidden) {
    if (realtimeReconnectTimer) {
      clearTimeout(realtimeReconnectTimer);
      realtimeReconnectTimer = null;
    }
    realtimeSource?.close();
    realtimeSource = null;
    socketIoSource?.close();
    socketIoSource = null;
    return;
  }
  pollStatus();
  connectRealtime();
});

showView(viewFromHash(), false);
seedCounters();
loadAdminSessions();
loadApiTokens();
detectRealtimeTransport().finally(connectRealtime);
setTimeout(pollStatus, 1200);
setInterval(pollStatus, 5000);
setInterval(() => {
  if (!document.hidden) updateTelemetryIndicator();
}, 1000);
setInterval(() => {
  if (!document.hidden && !$('#profile-security')?.hidden) refreshCertificateSettings();
}, 30000);
restoreOperatorViewState();
