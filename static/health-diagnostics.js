/* Authenticated, read-only diagnostics. Responses never survive a session change. */
(() => {
  "use strict";
  const panel = document.querySelector("#health-panel");
  if (!panel) return;
  const list = document.querySelector("#health-checks");
  const status = document.querySelector("#health-status");
  const refresh = document.querySelector("#health-refresh");
  const allowed = () => typeof currentRole !== "undefined" && ["owner", "operator", "viewer"].includes(currentRole);
  let epoch = 0, pending = false, controller = null;
  const names = { routeros: "RouterOS connection", redis: "Session storage", database: "Database", storage: "Data filesystem", certificate: "Portal certificate" };
  const states = { ok: "Healthy", warning: "Needs attention", unavailable: "Unavailable", not_configured: "Not configured", unknown: "Unknown" };
  function reset() {
    epoch++;
    controller?.abort(); controller = null; pending = false;
    list.replaceChildren(); status.textContent = "Health checks have not been loaded.";
    status.dataset.state = "info"; refresh.disabled = false;
  }
  function bytes(value) {
    return typeof formatBytes === "function" ? formatBytes(value) : "Unavailable";
  }
  function render(report) {
    list.replaceChildren();
    for (const check of report.checks || []) {
      if (!Object.hasOwn(names, check.component)) continue;
      const card = document.createElement("li"), heading = document.createElement("div"), title = document.createElement("h3"), badge = document.createElement("span");
      card.className = "health-check"; card.dataset.state = Object.hasOwn(states, check.status) ? check.status : "unknown";
      heading.className = "health-check-heading"; heading.dataset.component = check.component; title.textContent = names[check.component];
      badge.className = "health-check-badge"; badge.textContent = Object.hasOwn(states, check.status) ? states[check.status] : "Unknown";
      heading.append(title, badge); card.append(heading);
      const summary = document.createElement("p"), guidance = document.createElement("p");
      summary.textContent = check.summary || "Check unavailable."; guidance.className = "health-guidance";
      guidance.textContent = check.guidance || "Check this component's configuration."; card.append(summary);
      const details = [];
      if (check.free_bytes !== undefined && check.total_bytes !== undefined) details.push(bytes(check.free_bytes) + " available / " + bytes(check.total_bytes) + " total");
      if (Number.isSafeInteger(check.certificate_expires_at)) details.push("Leaf certificate expires " + new Date(check.certificate_expires_at * 1000).toLocaleString());
      if (Number.isSafeInteger(check.latency_ms) && check.latency_ms >= 0) details.push("Probe " + check.latency_ms + " ms");
      if (details.length) { const detail = document.createElement("p"); detail.className = "health-details"; detail.textContent = details.join(" · "); card.append(detail); }
      card.append(guidance); list.append(card);
    }
    const time = Number.isSafeInteger(report.checked_at) ? new Date(report.checked_at * 1000).toLocaleString() : "unknown time";
    status.textContent = "Checked " + time + ". Read-only checks; results are cached for up to 15 seconds. Nothing was changed.";
    status.dataset.state = "info";
  }
  async function open() {
    if (!allowed() || panel.hidden || pending) return;
    const requestEpoch = ++epoch, generation = portalGeneration;
    const current = () => allowed() && !panel.hidden && generation === portalGeneration && requestEpoch === epoch;
    pending = true; refresh.disabled = true; list.replaceChildren(); status.textContent = "Checking components…";
    status.dataset.state = "info"; controller = new AbortController();
    const requestController = controller, signal = requestController.signal;
    const timeout = setTimeout(() => requestController.abort(), 12000);
    try {
      const response = await fetch("/api/health-diagnostics", { credentials: "same-origin", cache: "no-store", signal });
      if (!response.ok) throw new Error("health_unavailable");
      const report = await response.json();
      if (current()) render(report);
    } catch {
      if (current()) { list.replaceChildren(); status.textContent = "Health checks could not be loaded. Check your connection and sign-in, then retry."; status.dataset.state = "error"; }
    } finally {
      clearTimeout(timeout);
      if (requestEpoch === epoch) { pending = false; controller = null; refresh.disabled = false; }
    }
  }
  refresh.addEventListener("click", () => { void open(); });
  new MutationObserver(() => { if (!allowed() || document.querySelector("#portal-card").hidden) reset(); }).observe(document.body, { attributes: true, subtree: true, attributeFilter: ["hidden", "class"] });
  globalThis.portalHealth = { open, reset };
})();
