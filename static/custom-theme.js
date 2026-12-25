/* Custom brand appearance. Website content is rendered only as data. */
(() => {
  "use strict";
  const theme = window.portalTheme;
  if (!theme) return;
  const root = document.documentElement;
  const $ = (selector) => document.querySelector(selector);
  const dialog = $("#custom-brand-dialog");
  const form = $("#custom-brand-form");
  const urlInput = $("#custom-brand-url");
  const status = $("#custom-brand-status");
  const result = $("#custom-brand-result");
  const previewButton = $("#custom-brand-preview");
  const applyButton = $("#custom-brand-apply");
  const previewBar = $("#custom-brand-preview-bar");
  const login = $("#custom-brand-login");
  const loginLogo = $("#custom-brand-login-logo");
  const loginName = $("#custom-brand-login-name");
  const previewLogo = $("#custom-brand-preview-logo");
  const vars = ["--gallery-bg", "--gallery-panel", "--gallery-raised", "--gallery-field", "--gallery-chrome", "--gallery-ink", "--gallery-muted", "--gallery-border", "--gallery-accent", "--gallery-accent-soft", "--gallery-action-ink", "--gallery-stage", "--gallery-font", "--gallery-shadow", "--gallery-radius"];
  const safeFonts = new Map([["Arial", "Arial, sans-serif"], ["Verdana", "Verdana, sans-serif"], ["Tahoma", "Tahoma, sans-serif"], ["Georgia", "Georgia, serif"], ["Times New Roman", '"Times New Roman", serif'], ["Courier New", '"Courier New", monospace'], ["Geist", '"Geist", sans-serif'], ["system-ui", "system-ui, sans-serif"]]);
  let published = null, active = null, candidate = null, before = null, previewing = false, busy = false, previewFace = null;
  const hex = (value, fallback) => typeof value === "string" && /^#[a-f\d]{6}$/i.test(value) ? value.toLowerCase() : fallback;
  function rgb(value) { return [1, 3, 5].map(i => parseInt(value.slice(i, i + 2), 16)); }
  function color(parts) { return "#" + parts.map(v => Math.max(0, Math.min(255, Math.round(v))).toString(16).padStart(2, "0")).join(""); }
  function mix(a, b, amount) { const x = rgb(a), y = rgb(b); return color(x.map((v, i) => v * (1 - amount) + y[i] * amount)); }
  function luminance(c) { const p = rgb(c).map(n => { n /= 255; return n <= .04045 ? n / 12.92 : ((n + .055) / 1.055) ** 2.4; }); return p[0] * .2126 + p[1] * .7152 + p[2] * .0722; }
  function contrast(a, b) { const x = luminance(a), y = luminance(b); return (Math.max(x, y) + .05) / (Math.min(x, y) + .05); }
  function legible(foreground, background, minimum = 4.5) {
    if (contrast(foreground, background) >= minimum) return foreground;
    const target = contrast("#ffffff", background) >= contrast("#101820", background) ? "#ffffff" : "#101820";
    for (let n = 1; n <= 20; n++) { const next = mix(foreground, target, n / 20); if (contrast(next, background) >= minimum) return next; }
    return target;
  }
  function localLogo(value, preview = false) {
    if (typeof value !== "string") return null;
    try {
      const u = new URL(value, location.origin);
      if (u.origin !== location.origin || u.search || u.hash) return null;
      if (preview && /^\/api\/branding\/preview\/[a-zA-Z0-9_-]+\/logo$/.test(u.pathname)) return u.pathname;
      if (!preview && u.pathname === "/api/branding/logo") return u.pathname;
    } catch { /* Invalid logo is ignored. */ }
    return null;
  }
  function loadPreviewFont(item) {
    if (typeof item.font_url !== "string" || typeof FontFace === "undefined") return;
    let path;
    try {
      const u = new URL(item.font_url, location.origin);
      if (u.origin !== location.origin || u.search || u.hash || !/^\/api\/branding\/preview\/[a-zA-Z0-9_-]+\/font$/.test(u.pathname)) return;
      path = u.pathname;
    } catch { return; }
    const face = new FontFace("Organisation Preview", `url("${path}")`, { weight:"100 900" });
    face.load().then(loaded => {
      if (candidate !== item) return;
      if (previewFace) document.fonts.delete(previewFace);
      document.fonts.add(loaded); previewFace = loaded; item.previewFontReady = true;
      if (active === item) drawBrand();
    }).catch(() => { /* Keep the safe fallback if a font cannot be loaded. */ });
  }
  function setImage(image, path, revision) {
    if (!path) { image.hidden = true; image.removeAttribute("src"); return; }
    image.hidden = false;
    image.src = path + (revision ? "?v=" + encodeURIComponent(revision) : "");
  }
  function palette(brand, tone) {
    const originalBg = hex(brand.background_color, "#f6f7fa");
    const originalInk = hex(brand.text_color, "#172332");
    const primary = hex(brand.primary_color, "#1768a5");
    const base = tone === "dark" ? mix(originalBg, "#090e16", .90) : tone === "gray" ? mix(originalBg, "#d8dcdf", .82) : mix(originalBg, "#ffffff", .78);
    const panel = mix(base, tone === "dark" ? "#ffffff" : "#ffffff", tone === "dark" ? .055 : .65);
    const raised = mix(base, "#ffffff", tone === "dark" ? .10 : .45);
    const ink = legible(originalInk, panel, 7);
    const muted = legible(mix(ink, panel, .25), panel, 4.5);
    const accent = legible(primary, panel, 4.5);
    const actionInk = contrast("#ffffff", accent) >= contrast("#101820", accent) ? "#ffffff" : "#101820";
    const font = brand.previewFontReady ? '"Organisation Preview", system-ui, sans-serif' : brand.font_url === "/api/branding/font" ? '"Organisation Brand", system-ui, sans-serif' : (safeFonts.get(brand.font_family) || "system-ui, sans-serif");
    return { "--gallery-bg":base, "--gallery-panel":panel, "--gallery-raised":raised, "--gallery-field":tone === "dark" ? mix(base, "#000000", .2) : "#ffffff", "--gallery-chrome":mix(base, panel, .25), "--gallery-ink":ink, "--gallery-muted":muted, "--gallery-border":mix(ink, panel, .65), "--gallery-accent":accent, "--gallery-accent-soft":mix(accent, panel, .89), "--gallery-action-ink":actionInk, "--gallery-stage":`linear-gradient(140deg, ${base}, ${mix(base, primary, .12)})`, "--gallery-font":font, "--gallery-shadow":tone === "dark" ? "0 12px 36px #00000055" : "0 12px 36px #12203318", "--gallery-radius":"14px" };
  }
  function drawBrand() {
    for (const prop of vars) root.style.removeProperty(prop);
    const visible = root.dataset.style === "custom" && !!active;
    login.hidden = !visible;
    if (!visible) return;
    for (const [name, value] of Object.entries(palette(active, root.dataset.tone))) root.style.setProperty(name, value);
    loginName.textContent = typeof active.site_name === "string" ? active.site_name.slice(0, 100) : "";
    const path = localLogo(active.logo_url, active === candidate);
    setImage(loginLogo, path, active === candidate ? null : active.revision);
    loginName.hidden = Boolean(path);
    loginLogo.alt = loginName.textContent ? loginName.textContent + " logo" : "Organisation logo";
  }
  loginLogo.addEventListener("error", () => { loginLogo.hidden = true; loginName.hidden = false; });
  document.addEventListener("portal-theme-change", drawBrand);
  function selectCustom(brand, persist = false) { active = brand; theme.set("custom", theme.get().tone, persist); }
  function restore() {
    previewing = false; previewBar.hidden = true; active = published;
    if (before) { theme.set(before.style, before.tone, false); before = null; } else drawBrand();
  }
  function close() { restore(); if (dialog.open) dialog.close(); }
  function setBusy(value) { busy = value; $("#custom-brand-scan").disabled = value; previewButton.disabled = value || !candidate; applyButton.disabled = value || !candidate; $("#custom-brand-preview-apply").disabled = value; }
  function present(item) {
    $("#custom-brand-name").textContent = String(item.site_name || "Your organisation").slice(0, 100);
    $("#custom-brand-source").textContent = String(item.source_url || "").slice(0, 300);
    $("#custom-brand-font").textContent = "Typography: " + String(item.font_family || "System font").slice(0, 100);
    const path = localLogo(item.logo_url, true); setImage(previewLogo, path, null);
    $("#custom-brand-initial").textContent = path ? "" : String(item.site_name || "B").slice(0, 1).toUpperCase();
    const colors = [hex(item.primary_color, "#1768a5"),hex(item.background_color, "#f6f7fa"),hex(item.text_color, "#172332")];
    [...$("#custom-brand-swatches").children].forEach((el, i) => { el.style.backgroundColor = colors[i]; el.title = colors[i]; });
    const warnings = $("#custom-brand-warnings"); warnings.replaceChildren();
    if (Array.isArray(item.warnings)) for (const message of item.warnings.slice(0, 8)) { const li = document.createElement("li"); li.textContent = String(message).slice(0, 200); warnings.append(li); }
    result.hidden = false;
  }
  $("#custom-theme-open").addEventListener("click", () => {
    if (dialog.open) return;
    before = theme.get(); candidate = null; result.hidden = true; $("#custom-brand-warnings").replaceChildren();
    const owner = typeof currentRole !== "undefined" && currentRole === "owner";
    form.hidden = !owner;
    $("#custom-brand-use-saved").hidden = !published;
    status.textContent = owner ? "" : "Only the portal owner can build or apply an organisation theme.";
    setBusy(false); dialog.showModal(); if (owner) urlInput.focus();
  });
  $("#custom-brand-close").addEventListener("click", close);
  $("#custom-brand-cancel").addEventListener("click", close);
  $("#custom-brand-preview-cancel").addEventListener("click", close);
  $("#custom-brand-use-saved").addEventListener("click", () => { if (!published) return; active = published; before = null; theme.set("custom", theme.get().tone, true); dialog.close(); });
  dialog.addEventListener("cancel", event => { event.preventDefault(); close(); });
  form.addEventListener("submit", async event => {
    event.preventDefault(); if (busy) return;
    candidate = null; result.hidden = true; $("#custom-brand-warnings").replaceChildren(); setBusy(true); status.textContent = "Scanning the website’s branding…";
    try {
      const response = await fetch("/api/branding/scan", { method:"POST", headers:{ "content-type":"application/json", "x-csrf-token":csrfToken || "" }, body:JSON.stringify({ url:urlInput.value.trim() }) });
      if (!response.ok) {
        const detail = await response.json().catch(() => ({}));
        if (detail.error === "branding_unsafe_url") throw new Error("Use a publicly accessible website. Private network and local addresses cannot be scanned.");
        if (detail.error === "branding_scan_timeout") throw new Error("The website took too long to respond. Please try again.");
        throw new Error("Unable to scan this website. Check its address and try again.");
      }
      const item = await response.json();
      if (!item || typeof item.scan_id !== "string" || !/^[a-zA-Z0-9_-]{1,128}$/.test(item.scan_id)) throw new Error("The website scan returned an invalid result.");
      candidate = item; present(item); loadPreviewFont(item); status.textContent = "Scan complete. Review the result or try a live preview.";
    } catch (error) { status.textContent = error instanceof Error ? error.message : "Unable to scan this website."; }
    finally { setBusy(false); }
  });
  previewButton.addEventListener("click", () => { if (!candidate || busy) return; previewing = true; selectCustom(candidate); dialog.close(); previewBar.hidden = false; });
  async function apply() {
    if (!candidate || busy) return; setBusy(true); status.textContent = "Applying your organisation theme…";
    try {
      const response = await fetch("/api/branding", { method:"POST", headers:{ "content-type":"application/json", "x-csrf-token":csrfToken || "" }, body:JSON.stringify({ scan_id:candidate.scan_id }) });
      if (!response.ok) throw new Error("Could not apply the theme. The scan may have expired; scan the website again.");
      const item = await response.json();
      if (!item || !item.enabled || typeof item.revision !== "string") throw new Error("The saved theme could not be verified.");
      published = item; active = item; theme.setRevision(item.revision); theme.set("custom", theme.get().tone, true);
      before = null; previewing = false; previewBar.hidden = true; if (dialog.open) dialog.close();
    } catch (error) { status.textContent = error instanceof Error ? error.message : "Could not apply the theme."; if (!dialog.open) { previewBar.hidden = true; dialog.showModal(); } }
    finally { setBusy(false); }
  }
  applyButton.addEventListener("click", apply); $("#custom-brand-preview-apply").addEventListener("click", apply);
  (async () => {
    try {
      const response = await fetch("/api/branding", { cache:"no-store" });
      if (!response.ok) return;
      const item = await response.json(); if (!item || !item.enabled || typeof item.revision !== "string") return;
      published = item; if (previewing) return;
      active = item; const selected = theme.get();
      if (selected.brandRevision !== item.revision) { theme.setRevision(item.revision); theme.set("custom", selected.tone, true); }
      else drawBrand();
    } catch { /* Other portal themes remain available if branding cannot load. */ }
  })();
})();
