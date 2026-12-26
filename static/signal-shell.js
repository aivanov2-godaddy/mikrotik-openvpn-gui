/* Listen to the same section and dialog state that drives keyboard and touch navigation. */
(() => {
  "use strict";
  const root = document.documentElement;
  const body = document.body;
  const sidebar = document.getElementById("sidebar-nav");
  const title = document.getElementById("signal-route-title");
  const routeTitle = document.getElementById("view-title");
  const reduced = matchMedia("(prefers-reduced-motion: reduce)");
  const observer = new MutationObserver(syncView);
  let attached = false;
  let sceneLoad;
  let arrival;

  function syncView() {
    const active = sidebar.querySelector('[aria-current="page"]');
    const dialog = document.querySelector("dialog[open]");
    let view = "login";
    let label = "Private access";
    if (body.classList.contains("owner-mode")) {
      view = active?.dataset.view || "overview";
      label = routeTitle.textContent.trim() || "Overview";
    } else if (!document.getElementById("portal-card").hidden) {
      view = "client";
      label = "Your VPN access";
    }
    if (dialog) {
      if (dialog.id === "owner-security-dialog") view = "security";
      if (dialog.id === "administrators-dialog") view = "administrators";
    }
    title.textContent = label;
    if (body.dataset.signalView === view) return;
    body.dataset.signalView = view;
    document.dispatchEvent(new Event("signal-view-change"));
    arrival?.cancel();
    if (!reduced.matches && body.classList.contains("owner-mode")) {
      arrival = title.animate([
        { opacity: .35, transform: "translateY(.16em)" },
        { opacity: 1, transform: "translateY(0)" }
      ], {duration: 380, easing: "cubic-bezier(.2,.8,.2,1)"});
    }
  }

  function attach() {
    const selected = root.dataset.style === "signal";
    if (selected === attached) return;
    attached = selected;
    if (!selected) {
      observer.disconnect();
      arrival?.cancel();
      delete body.dataset.signalView;
      return;
    }
    observer.observe(sidebar, {subtree: true, attributes: true, attributeFilter: ["aria-current"]});
    observer.observe(routeTitle, {childList: true});
    observer.observe(body, {attributes: true, attributeFilter: ["class"]});
    observer.observe(document.getElementById("portal-card"), {attributes: true, attributeFilter: ["hidden"]});
    for (const dialog of document.querySelectorAll("dialog")) {
      observer.observe(dialog, {attributes: true, attributeFilter: ["open"]});
    }
    syncView();
    sceneLoad ??= import("./signal-stage.js").catch(() => { sceneLoad = undefined; });
  }

  document.addEventListener("portal-theme-change", attach);
  attach();
})();
