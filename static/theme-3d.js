(() => {
  "use strict";

  const stage = document.querySelector(".orbit-stage");
  if (!stage || stage.querySelector(".three-d-scene")) return;

  // A decorative network environment; no controls or user data live here.
  const element = (className, parent) => {
    const node = document.createElement("div");
    node.className = className;
    parent.appendChild(node);
    return node;
  };

  const scene = element("three-d-scene", stage);
  scene.setAttribute("aria-hidden", "true");
  element("three-d-haze", scene);
  const sculpture = element("three-d-sculpture", scene);
  const interaction = element("three-d-interaction", sculpture);
  const world = element("three-d-world", interaction);
  const floor = element("three-d-floor", world);
  element("three-d-floor-inner", floor);
  for (let i = 1; i <= 5; i += 1) {
    const cable = element(`three-d-cable three-d-cable-${i}`, world);
    element("three-d-pulse", cable);
  }
  for (let i = 1; i <= 5; i += 1) {
    const tower = element(`three-d-tower three-d-tower-${i}`, world);
    element("three-d-tower-front", tower);
    element("three-d-tower-side", tower);
    element("three-d-tower-top", tower);
  }
  const hub = element("three-d-hub", world);
  element("three-d-hub-plinth", hub);
  element("three-d-hub-core", hub);
  element("three-d-hub-beacon", hub);
  for (let i = 1; i <= 4; i += 1) element(`three-d-node three-d-node-${i}`, world);

  // CSP-safe discrete positions are interpolated in CSS: no inline styles,
  // no background requestAnimationFrame loop, and no movement from touch.
  const reduceMotion = window.matchMedia("(prefers-reduced-motion: reduce)");
  const positions = ["far-start", "start", "center", "end", "far-end"];
  let scheduled = false;
  let pointerX = "center";
  let pointerY = "center";
  const applyPosition = () => {
    scheduled = false;
    sculpture.dataset.tiltX = pointerX;
    sculpture.dataset.tiltY = pointerY;
  };
  const schedulePosition = () => {
    if (!scheduled) {
      scheduled = true;
      requestAnimationFrame(applyPosition);
    }
  };
  window.addEventListener("pointermove", (event) => {
    if (document.documentElement.dataset.style !== "three-d" || event.pointerType === "touch" || reduceMotion.matches) return;
    const position = (value, size) => positions[Math.min(4, Math.max(0, Math.floor(5 * value / Math.max(1, size))))];
    pointerX = position(event.clientX, window.innerWidth);
    pointerY = position(event.clientY, window.innerHeight);
    schedulePosition();
  }, { passive: true });
  window.addEventListener("blur", () => {
    pointerX = "center";
    pointerY = "center";
    schedulePosition();
  });
})();
