/* A source is attached only after the signed-out screen and theme are known. */
(() => {
  const credits = new Map([
    ["cosmos", "ESO/B. Tafreshi"],
    ["vegas", "the Dronalist"],
    ["botanical", "Taryn Elliott"],
    ["arctic", "Karson"],
    ["ember", "U.S. Geological Survey"],
  ]);
  // These masters also have a Full HD encode for smaller displays and decoders.
  const hasHdAlternate = new Set(["cosmos", "vegas", "ember"]);
  const auth = document.querySelector("#auth-card");
  const signIn = document.querySelector("#signin-form");
  const stage = document.querySelector("#login-film-stage");
  const credit = document.querySelector("#login-film-credit");
  const motion = matchMedia("(prefers-reduced-motion: reduce)");
  const connection = navigator.connection;
  let activeStyle = "";
  let video = null;
  let failed = false;
  let startedForHdDisplay = false;

  function displayFitsHd() {
    const density = window.devicePixelRatio || 1;
    return innerWidth * density <= 1920 && innerHeight * density <= 1080;
  }

  function release() {
    if (!video) return;
    const former = video;
    video = null;
    former.pause();
    former.removeAttribute("src");
    former.load();
    former.remove();
  }

  function start() {
    if (!video) {
      const film = document.createElement("video");
      const masterUrl = "/theme-films/" + activeStyle + ".mp4";
      const hdUrl = "/theme-films/hd/" + activeStyle + ".mp4";
      const hasAlternate = hasHdAlternate.has(activeStyle);
      startedForHdDisplay = hasAlternate && displayFitsHd();
      let usingHd = startedForHdDisplay;
      film.muted = true;
      film.playsInline = true;
      film.loop = true;
      film.disablePictureInPicture = true;
      film.hidden = true;
      film.addEventListener("playing", () => {
        if (film !== video) return;
        film.hidden = false;
      });
      film.addEventListener("error", () => {
        if (film !== video) return;
        if (hasAlternate && !usingHd) {
          usingHd = true;
          film.hidden = true;
          film.src = hdUrl;
          sync();
          return;
        }
        release();
        failed = true;
      });
      film.src = usingHd ? hdUrl : masterUrl;
      video = film;
      stage.append(film);
    }
    const current = video;
    const requestedUrl = current.src;
    current.play().catch(error => {
      // Unsupported media also emits an error event; let that try the HD file.
      if (current !== video || current.src !== requestedUrl ||
          error.name === "AbortError" || error.name === "NotSupportedError") return;
      release();
      failed = true;
    });
  }

  function sync() {
    const style = document.documentElement.dataset.style;
    const next = !auth.hidden && !signIn.hidden && credits.has(style) ? style : "";
    if (next !== activeStyle) {
      release();
      activeStyle = next;
      stage.hidden = credit.hidden = !next;
      document.body.toggleAttribute("data-login-film", Boolean(next));
      failed = false;
      if (next) {
        credit.textContent = "Film: " + credits.get(next);
        credit.href = "/film-credits.html#" + next;
      }
    }
    if (!activeStyle || failed) return;
    if (motion.matches || connection?.saveData) {
      release();
    } else if (!document.hidden) {
      if (!video || video.paused) start();
    } else {
      video?.pause();
    }
  }

  motion.addEventListener("change", sync);
  connection?.addEventListener("change", sync);
  const observer = new MutationObserver(sync);
  for (const element of [auth, signIn]) {
    observer.observe(element, {attributes: true, attributeFilter: ["hidden"]});
  }
  document.addEventListener("portal-theme-change", sync);
  document.addEventListener("visibilitychange", sync);
  window.addEventListener("resize", () => {
    if (video && startedForHdDisplay && !displayFitsHd()) {
      release();
      sync();
    }
  });
  sync();
})();
