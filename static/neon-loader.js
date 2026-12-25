// NEON only decorates the existing introduction. Authentication never waits for WebGL.
(() => {
  const host = document.getElementById("neon-scene");
  const auth = document.getElementById("auth-card");
  // Move the highlight with the pointer. Keep focused fields stationary.
  const motion = matchMedia("(hover: hover) and (pointer: fine) and (prefers-reduced-motion: no-preference)");
  let frame = 0;
  function reset() {
    cancelAnimationFrame(frame);
    for (const key of ["--tilt-x", "--tilt-y", "--light-x", "--light-y"]) auth.style.removeProperty(key);
  }
  auth.addEventListener("pointermove", event => {
    if (!enabled() || !motion.matches || event.pointerType === "touch") return;
    cancelAnimationFrame(frame);
    frame = requestAnimationFrame(() => {
      const box = auth.getBoundingClientRect();
      if (!box.width || !box.height) return;
      const x = (event.clientX - box.left) / box.width;
      const y = (event.clientY - box.top) / box.height;
      auth.style.setProperty("--tilt-x", (0.5 - y) * 4 + "deg");
      auth.style.setProperty("--tilt-y", (x - 0.5) * 5 + "deg");
      auth.style.setProperty("--light-x", x * 100 + "%");
      auth.style.setProperty("--light-y", y * 100 + "%");
    });
  });
  auth.addEventListener("pointerleave", reset);
  motion.addEventListener("change", reset);
  let dispose;
  const enabled = () => document.documentElement.dataset.style === "neon" && !auth.hidden;

  async function sync() {
    if (!enabled()) {
      reset();
      dispose?.();
      dispose = undefined;
      return;
    }
    if (dispose) return;
    try {
      const scene = await import("/neon/entry.js");
      if (enabled() && !dispose) dispose = scene.mount(host);
    } catch {
      host.dataset.renderer = "fallback";
    }
  }

  document.addEventListener("portal-theme-change", sync);
  new MutationObserver(sync).observe(auth, { attributes: true, attributeFilter: ["hidden"] });
  sync();
})();
