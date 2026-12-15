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
  const allowed = () => ["owner", "operator", "viewer"].includes(currentRole);
  const current = (generation, request) => allowed() && portalGeneration === generation && serial === request;
  const date = value => Number.isSafeInteger(value) ? new Date(value * 1000).toLocaleString() : "Unavailable";
  function duration(value) {
    if (!Number.isSafeInteger(value) || value < 0) return "Unavailable";
    const hours = Math.floor(value / 3600), minutes = Math.floor((value % 3600) / 60);
    return `${hours}h ${minutes}m ${value % 60}s`;
  }
  function bytes(value) {
    try {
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
  function field(row, label, value) {
    const item = document.createElement("p"), title = document.createElement("strong");
    title.textContent = `${label}: `; item.append(title, document.createTextNode(String(value))); row.append(item);
  }
  function render(row, available) {
    const item = document.createElement("li"), heading = document.createElement("h3");
    heading.textContent = row.username || "Unknown account"; item.append(heading);
    const label = row.end_reason ? (reasons[row.end_reason] || "End uncertain") : (available ? "Recently observed" : "Collection stale — current state unknown");
    field(item, "State", label);
    field(item, "Source IP", row.source_ip || "Not reported");
    field(item, "Assigned IP", row.assigned_ip || "Not reported");
    field(item, "First seen", date(row.first_seen_at));
    field(item, "Last seen", date(row.last_seen_at));
    if (row.ended_observed_at != null) field(item, "End observation", date(row.ended_observed_at));
    field(item, "Estimated connection start", date(row.estimated_started_at));
    field(item, "VPN session uptime at last observation", duration(row.router_reported_uptime_seconds));
    field(item, "Observed span", duration(row.last_seen_at - row.first_seen_at));
    field(item, "Observed upload / download", row.measured_intervals > 0 ? `${bytes(row.upload_bytes)} / ${bytes(row.download_bytes)}` : "No measured intervals");
    field(item, "Traffic coverage", `${row.measured_intervals || 0} measured intervals; ${row.excluded_intervals || 0} excluded or baseline intervals. Not full session totals.`);
    return item;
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
    if (!append) { list.replaceChildren(); cursor = null; filterKey = key; coverage.textContent = ""; }
    refresh.disabled = true; more.disabled = true; more.hidden = true;
    status.textContent = "Reading connection observations…"; status.dataset.state = "info";
    try {
      const response = await fetch(`/api/connection-history?${query}`, { cache: "no-store", signal: controller.signal });
      const body = await response.json();
      if (!current(generation, request) || key !== queryKey()) return;
      if (!response.ok) throw new Error(body.error || "connection_history_unavailable");
      const rows = Array.isArray(body.observations) ? body.observations : [];
      for (const row of rows.slice(0, Math.max(0, 500 - list.children.length))) list.append(render(row, body.collection_available === true));
      cursor = Number.isSafeInteger(body.next_before) && body.next_before > 0 ? body.next_before : null;
      more.hidden = !cursor || list.children.length >= 500; coverage.textContent = body.coverage_note || "";
      status.textContent = `${list.children.length ? "Connection observations loaded." : "No matching connection observations yet."} Last successful sample: ${date(body.last_sample_at)}.${body.collection_available ? "" : " Collection unavailable or stale; current connection state is unknown."}${list.children.length >= 500 ? " Showing at most 500 observations; narrow the filters to see a smaller set." : ""}`;
      status.dataset.state = body.collection_available ? "info" : "warning";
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
    serial++; controller?.abort(); controller = null; cursor = null; filterKey = "";
    list.replaceChildren(); form.reset(); coverage.textContent = "";
    status.textContent = "Connection history has not been loaded."; status.dataset.state = "info";
    more.hidden = true; more.disabled = false; refresh.disabled = false;
  }
  form.addEventListener("submit", event => { event.preventDefault(); void load(); });
  refresh.addEventListener("click", () => { void load(); });
  more.addEventListener("click", () => { void load(true); });
  globalThis.portalConnections = { open: () => load(), reset };
})();
