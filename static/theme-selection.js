/* Browser-local appearance choices. No account data or network requests. */
(() => {
  "use strict";
  const root = document.documentElement;
  const styles = new Map([["orbit", "Orbit"], ["status", "Status"], ["three-d", "3D OVPN"], ["neon", "NEON"], ["signal", "Signal"], ["aurora", "Aurora"], ["graphite", "Graphite"], ["cosmos", "Cosmos"], ["vegas", "Las Vegas"], ["botanical", "Botanical"], ["arctic", "Arctic"], ["ember", "Ember"], ["custom", "Custom"]]);
  const tones = new Set(["light", "dark", "gray"]);
  const key = "vpn-portal-appearance-v1";
  let saved = {};
  try { saved = JSON.parse(localStorage.getItem(key) || "{}"); } catch { saved = {}; }
  let style = styles.has(saved?.style) ? saved.style : "orbit";
  let tone = tones.has(saved?.tone) ? saved.tone : "dark";
  let brandRevision = typeof saved?.brandRevision === "string" ? saved.brandRevision : null;
  const cards = [...document.querySelectorAll("[data-theme-option]")];
  const toneInputs = [...document.querySelectorAll('input[name="theme-tone"]')];
  const label = document.querySelector("#themes-selection");
  const workspaceName = document.querySelector("#theme-workspace-name");
  const edition = document.querySelector("#theme-edition");
  function apply(persist = true) {
    root.dataset.style = style;
    root.dataset.tone = tone;
    for (const card of cards) card.setAttribute("aria-pressed", String(card.dataset.themeOption === style));
    for (const input of toneInputs) input.checked = input.value === tone;
    if (label) label.textContent = `${styles.get(style)} · ${tone[0].toUpperCase()}${tone.slice(1)}`;
    if (workspaceName) workspaceName.textContent = `${styles.get(style).toUpperCase()} WORKSPACE`;
    if (edition) edition.textContent = `OPENVPN PORTAL / ${styles.get(style).toUpperCase()} EDITION`;
    if (persist) { try { localStorage.setItem(key, JSON.stringify(brandRevision ? { style, tone, brandRevision } : { style, tone })); } catch { /* The choices still work for this page. */ } }
    document.dispatchEvent(new Event("portal-theme-change"));
  }
  for (const card of cards) card.addEventListener("click", () => {
    if (card.dataset.themeOption === "custom") return; // Opens the custom-brand dialog.
    if (!styles.has(card.dataset.themeOption)) return;
    style = card.dataset.themeOption;
    apply();
  });
  for (const input of toneInputs) input.addEventListener("change", () => {
    if (!input.checked || !tones.has(input.value)) return;
    tone = input.value;
    apply();
  });
  if (typeof window !== "undefined") window.portalTheme = {
    get: () => ({ style, tone, brandRevision }),
    set(nextStyle, nextTone, persist = true) { if (!styles.has(nextStyle) || !tones.has(nextTone)) return; style = nextStyle; tone = nextTone; apply(persist); },
    setRevision(value) { brandRevision = typeof value === "string" ? value : null; },
  };
  apply(false);
})();
