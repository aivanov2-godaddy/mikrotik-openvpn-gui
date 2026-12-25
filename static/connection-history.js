(() => {
  "use strict";
  const form = document.querySelector("#connection-filters");
  const list = document.querySelector("#connection-list");
  const status = document.querySelector("#connection-status");
  const coverage = document.querySelector("#connection-coverage");
  const more = document.querySelector("#connection-more");
  const refresh = document.querySelector("#connection-refresh");
  const days = document.querySelector("#connection-days");
  const username = document.querySelector("#connection-username");
  const state = document.querySelector("#connection-state");
  let serial = 0, cursor = null, controller = null, filterKey = "";
  let observations = [], groups = new Map();
  const allowed = () => ["owner", "operator", "viewer"].includes(currentRole);
  const current = (generation, request) => allowed() && portalGeneration === generation && serial === request;
  const date = value => {
    if (!Number.isSafeInteger(value) || value <= 0) return "Unavailable";
    const time = new Date(value * 1000);
    return Number.isNaN(time.getTime()) ? "Unavailable" : time.toLocaleString();
  };
  function duration(value) {
    if (!Number.isSafeInteger(value) || value < 0) return "Unavailable";
    const hours = Math.floor(value / 3600), minutes = Math.floor((value % 3600) / 60);
    return `${hours}h ${minutes}m ${value % 60}s`;
  }
  function bytes(value) {
    try {
      if (!(typeof value === "string" && /^[0-9]+$/.test(value)) && !(Number.isSafeInteger(value) && value >= 0)) return "Unavailable";
      const count = BigInt(value);
      if (count < 0n) return "Unavailable";
      const unit = count >= 1000000000000n ? 1000000000000n : 1000000000n;
      return `${count / unit}.${((count % unit) * 100n / unit).toString().padStart(2, "0")} ${unit === 1000000000000n ? "TB" : "GB"}`;
    } catch { return "Unavailable"; }
  }
  const reasons = {
    not_observed: "No longer observed", observation_gap: "Collection gap — end unknown",
    collector_restart: "Collector restarted — end unknown", session_changed: "Session changed — end unknown",
    router_restarted: "Router uptime changed — end unknown", account_unbound: "Account binding changed — end unknown"
  };
  function field(row, label, value, wide = false) {
    const item = document.createElement("div"), title = document.createElement("dt"), content = document.createElement("dd");
    item.className = wide ? "connection-fact connection-fact-wide" : "connection-fact";
    title.textContent = label; content.textContent = String(value); item.append(title, content); row.append(item);
  }
  function render(row, available, tag = "li") {
    row = row && typeof row === "object" && !Array.isArray(row) ? row : {};
    const item = document.createElement(tag), header = document.createElement("div"), heading = document.createElement("h3"), badge = document.createElement("span");
    item.className = "connection-card"; header.className = "connection-card-heading";
    heading.className = "connection-account"; heading.textContent = typeof row.username === "string" && row.username ? row.username : "Unknown account";
    const label = row.end_reason ? (typeof row.end_reason === "string" && Object.hasOwn(reasons, row.end_reason) ? reasons[row.end_reason] : "End uncertain") : (row.ended_observed_at != null ? "End observed — reason unavailable" : (available ? "Recently observed" : "Collection stale — current state unknown"));
    badge.className = "connection-state-badge"; badge.textContent = label;
    badge.dataset.state = row.end_reason === "not_observed" ? "ended" : (row.end_reason || row.ended_observed_at != null || !available ? "uncertain" : "observed");
    header.append(heading, badge); item.append(header);
    const facts = document.createElement("dl"); facts.className = "connection-facts";
    const reported = value => typeof value === "string" && value ? value : "Not reported";
    field(facts, "Source IP", reported(row.source_ip));
    field(facts, "Assigned IP", reported(row.assigned_ip));
    field(facts, "Last seen", date(row.last_seen_at));
    field(facts, "Uptime at last observation (router estimate)", duration(row.router_reported_uptime_seconds));
    const measured = Number.isSafeInteger(row.measured_intervals) && row.measured_intervals >= 0;
    field(facts, "Observed upload / download", measured ? (row.measured_intervals > 0 ? `${bytes(row.upload_bytes)} / ${bytes(row.download_bytes)}` : "No measured intervals") : "Measurement unavailable", true);
    item.append(facts);
    const detail = document.createElement("details"), summary = document.createElement("summary"), timing = document.createElement("dl"), note = document.createElement("p");
    detail.className = "connection-details"; summary.textContent = "Timing and traffic details"; timing.className = "connection-facts connection-timing";
    field(timing, "First seen", date(row.first_seen_at));
    field(timing, "Estimated connection start", date(row.estimated_started_at));
    if (row.ended_observed_at != null) field(timing, "End observation", date(row.ended_observed_at));
    const span = Number.isSafeInteger(row.first_seen_at) && row.first_seen_at > 0 && Number.isSafeInteger(row.last_seen_at) && row.last_seen_at >= row.first_seen_at ? row.last_seen_at - row.first_seen_at : null;
    field(timing, "Observed span", duration(span));
    const count = value => Number.isSafeInteger(value) && value >= 0 ? String(value) : "Unavailable";
    field(timing, "Measured intervals", count(row.measured_intervals));
    field(timing, "Excluded or baseline intervals", count(row.excluded_intervals));
    note.className = "connection-detail-note"; note.textContent = "Not full session totals. First / last seen and an end observation are sampled observations, not exact connect / disconnect times. Gaps and ambiguous counters are excluded. Times use your device's local time.";
    detail.append(summary, timing, note); item.append(detail);
    return item;
  }
  // The collector identifies accounts, not physical devices. Keep distinct
  // observations intact and group only by the account identity it supplies.
  function renderGroups(available) {
    const previous = groups;
    groups = new Map();
    for (const [index, raw] of observations.entries()) {
      const row = raw && typeof raw === "object" && !Array.isArray(raw) ? raw : {};
      const name = typeof row.username === "string" && row.username ? row.username : null;
      const key = name === null ? `unknown:${index}` : `account:${name.toLowerCase()}`;
      if (!groups.has(key)) groups.set(key, { rows: [] });
      groups.get(key).rows.push(row);
    }
    const cards = [];
    for (const [key, group] of groups) {
      group.rows.sort((a, b) => (Number.isSafeInteger(b.last_seen_at) ? b.last_seen_at : 0) - (Number.isSafeInteger(a.last_seen_at) ? a.last_seen_at : 0) || (Number.isSafeInteger(b.id) ? b.id : 0) - (Number.isSafeInteger(a.id) ? a.id : 0));
      const card = render(group.rows[0], available);
      const timing = card.children[2];
      timing.open = previous.get(key)?.timing?.open === true;
      if (group.rows.length > 1) {
        const history = document.createElement("details"), summary = document.createElement("summary"), entries = document.createElement("div");
        history.className = "connection-history";
        history.open = previous.get(key)?.history?.open === true;
        summary.textContent = `Past observations loaded (${group.rows.length - 1})`;
        entries.className = "connection-history-entries";
        for (const row of group.rows.slice(1)) entries.append(render(row, available, "article"));
        history.append(summary, entries); card.append(history); group.history = history;
      }
      group.timing = timing;
      cards.push(card);
    }
    list.replaceChildren(...cards);
  }
  function queryKey() { return JSON.stringify([days.value, username.value.trim(), state.value]); }
  async function load(append = false) {
    if (!allowed()) return;
    if (append && (!cursor || queryKey() !== filterKey)) return;
    const generation = portalGeneration, request = ++serial;
    controller?.abort(); controller = new AbortController();
    const key = queryKey();
    const query = new URLSearchParams({ days: days.value, limit: "50" });
    if (username.value.trim()) query.set("username", username.value.trim());
    if (state.value) query.set("state", state.value);
    if (append && cursor) query.set("before", cursor);
    if (!append) { list.replaceChildren(); observations = []; groups = new Map(); cursor = null; filterKey = key; coverage.textContent = ""; }
    refresh.disabled = true; more.disabled = true; more.hidden = true;
    status.textContent = "Reading connection observations…"; status.dataset.state = "info";
    try {
      const response = await fetch(`/api/connection-history?${query}`, { cache: "no-store", signal: controller.signal });
      const body = await response.json();
      if (!current(generation, request) || key !== queryKey()) return;
      if (!response.ok) throw new Error(body.error || "connection_history_unavailable");
      const rows = Array.isArray(body.observations) ? body.observations : [];
      const available = body.collection_available === true;
      observations.push(...rows.slice(0, Math.max(0, 500 - observations.length)));
      renderGroups(available);
      cursor = Number.isSafeInteger(body.next_before) && body.next_before > 0 ? body.next_before : null;
      more.hidden = !cursor || observations.length >= 500; coverage.textContent = typeof body.coverage_note === "string" && body.coverage_note ? body.coverage_note : "Coverage details are unavailable.";
      status.textContent = `${observations.length ? `Connection observations loaded: ${groups.size} ${groups.size === 1 ? "account" : "accounts"}, ${observations.length} ${observations.length === 1 ? "observation" : "observations"}.` : "No matching connection observations yet."} Last successful sample: ${date(body.last_sample_at)}.${available ? "" : " Collection unavailable or stale; current connection state is unknown."}${observations.length >= 500 ? " Showing at most 500 observations; narrow the filters to see a smaller set." : ""}`;
      status.dataset.state = available ? "info" : "warning";
    } catch (error) {
      if (!current(generation, request) || error.name === "AbortError") return;
      cursor = null; more.hidden = true;
      status.textContent = error.message === "connection_history_filter_invalid" ? "Choose a valid username and filter range." : "Connection history is unavailable. Refresh to try again.";
      status.dataset.state = "error";
    } finally {
      if (current(generation, request)) { refresh.disabled = false; more.disabled = false; }
    }
  }
  function reset() {
    serial++; controller?.abort(); controller = null; cursor = null; filterKey = ""; observations = []; groups = new Map();
    list.replaceChildren(); form.reset(); coverage.textContent = "";
    status.textContent = "Connection history has not been loaded."; status.dataset.state = "info";
    more.hidden = true; more.disabled = false; refresh.disabled = false;
  }
  form.addEventListener("submit", event => { event.preventDefault(); void load(); });
  refresh.addEventListener("click", () => { void load(); });
  more.addEventListener("click", () => { void load(true); });
  globalThis.portalConnections = { open: () => load(), reset };
})();
