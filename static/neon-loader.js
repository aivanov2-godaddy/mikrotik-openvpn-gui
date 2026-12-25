// Keep React and the renderer off the critical path and out of other themes.
(() => {
  const root = document.documentElement;
  const form = document.getElementById("signin-form");
  const auth = document.getElementById("auth-card");
  const preview = document.getElementById("neon-preview");
  const host = document.getElementById("neon-landing");
  const isNeon = () => root.dataset.style === "neon";
  const signedOut = () => !auth.hidden && !form.hidden;
  let active, loading, dismissed = false, previewing = false, scroll = 0;

  function close() {
    const restore = previewing;
    previewing = false;
    dismissed = signedOut();
    active?.();
    active = null;
    if (location.hash.startsWith("#neon-")) history.replaceState(history.state, "", location.pathname + location.search);
    host.hidden = true;
    document.body.classList.remove("neon-open");
    if (restore) {
      window.scrollTo(0, scroll);
      preview.focus({ preventScroll: true });
    } else if (signedOut()) {
      window.scrollTo(0, 0);
      document.getElementById("identity").focus();
    }
  }

  function load() {
    const css = document.createElement("link");
    css.rel = "stylesheet";
    css.href = "/neon/styles.css";
    const ready = new Promise((resolve, reject) => {
      css.onload = resolve;
      css.onerror = () => { css.remove(); reject(new Error("NEON stylesheet unavailable")); };
    });
    document.head.append(css);
    return Promise.all([import("/neon/entry.js"), ready]);
  }

  function wanted() {
    return isNeon() && (previewing || (signedOut() && !dismissed && !auth.contains(document.activeElement)));
  }

  async function sync() {
    preview.hidden = !isNeon();
    if (!signedOut() || !isNeon()) dismissed = false;
    if (!auth.hidden || !isNeon()) previewing = false;
    if (!wanted()) {
      if (active) close();
      return;
    }
    if (active) return;
    try {
      loading ||= load();
      const [bundle] = await loading;
      if (active || !wanted()) return;
      scroll = window.scrollY;
      active = bundle.mount(host, close);
      host.hidden = false;
      document.body.classList.add("neon-open");
      window.scrollTo(0, 0);
      if (previewing) host.focus({ preventScroll: true });
    } catch {
      loading = null;
      close();
      preview.textContent = "Retry NEON preview";
    }
  }
  preview.addEventListener("click", () => { previewing = true; sync(); });
  document.addEventListener("keydown", event => {
    if (event.key === "Escape" && (active || previewing)) close();
  });
  document.addEventListener("portal-theme-change", sync);
  const observer = new MutationObserver(sync);
  for (const node of [auth, form]) observer.observe(node, { attributes: true, attributeFilter: ["hidden"] });
  sync();
})();
