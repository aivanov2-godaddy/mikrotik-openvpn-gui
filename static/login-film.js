/* A source is attached only after the signed-out screen and theme are known. */
(() => {
  const credits = new Map([
    ["cosmos", "ESO/B. Tafreshi"],
    ["vegas", "the Dronalist"],
    ["botanical", "Taryn Elliott"],
    ["arctic", "Karson"],
    ["ember", "U.S. Geological Survey"],
  ]);
  const auth = document.querySelector("#auth-card");
  const signIn = document.querySelector("#signin-form");
  const stage = document.querySelector("#login-film-stage");
  const controls = document.querySelector(".film-tools");
  const toggle = document.querySelector("#login-film-toggle");
  const credit = controls.querySelector("a");
  const motion = matchMedia("(prefers-reduced-motion: reduce)");
  const connection = navigator.connection;
  let activeStyle = "";
  let video = null;
  let wantsMotion = !motion.matches && !connection?.saveData;

  function setControl(playing) {
    toggle.textContent = playing ? "Pause background" : "Play background";
    toggle.dataset.playing = String(playing);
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
      film.muted = true;
      film.playsInline = true;
      film.loop = true;
      film.disablePictureInPicture = true;
      film.hidden = true;
      film.addEventListener("playing", () => {
        if (film !== video) return;
        film.hidden = false;
        setControl(true);
      });
      film.addEventListener("error", () => {
        if (film !== video) return;
        release();
        toggle.hidden = true;
      });
      film.src = "/theme-films/" + activeStyle + ".mp4";
      video = film;
      stage.append(film);
    }
    const current = video;
    current.play().catch(error => {
      if (current !== video || error.name === "AbortError") return;
      wantsMotion = false;
      setControl(false);
    });
  }

  function sync() {
    const style = document.documentElement.dataset.style;
    const next = !auth.hidden && !signIn.hidden && credits.has(style) ? style : "";
    if (next !== activeStyle) {
      release();
      activeStyle = next;
      stage.hidden = controls.hidden = !next;
      document.body.toggleAttribute("data-login-film", Boolean(next));
      toggle.hidden = false;
      if (next) {
        credit.textContent = "Film: " + credits.get(next);
        credit.href = "/film-credits.html#" + next;
      }
      setControl(false);
    }
    if (!activeStyle || toggle.hidden) return;
    if (wantsMotion && !document.hidden) {
      if (!video || video.paused) start();
    } else {
      video?.pause();
      setControl(false);
    }
  }

  toggle.addEventListener("click", () => {
    wantsMotion = toggle.dataset.playing !== "true";
    sync();
  });
  function preferenceChanged() {
    wantsMotion = !motion.matches && !connection?.saveData;
    if (!wantsMotion) release();
    sync();
  }
  motion.addEventListener("change", preferenceChanged);
  connection?.addEventListener("change", preferenceChanged);
  const observer = new MutationObserver(sync);
  for (const element of [auth, signIn]) {
    observer.observe(element, {attributes: true, attributeFilter: ["hidden"]});
  }
  document.addEventListener("portal-theme-change", sync);
  document.addEventListener("visibilitychange", sync);
  sync();
})();
