/* Device guidance and opaque per-account download markers. No credentials. */
(() => {
  "use strict";
  const panel = document.querySelector("#client-onboarding");
  const picker = document.querySelector("#onboarding-platform");
  const steps = document.querySelector("#onboarding-steps");
  const hint = document.querySelector("#onboarding-device-hint");
  const freshness = document.querySelector("#profile-freshness");
  const checkButton = document.querySelector("#check-profile-updates");
  const guideLink = document.querySelector("#onboarding-guide-link");
  if (!panel || !picker || !steps || !hint || !freshness || !checkButton || !guideLink) return;
  const guides = {
    windows: ["Windows", ["Install OpenVPN Connect for Windows from the official download page.", "Download your profile above. In OpenVPN Connect, add a profile using Upload File, or drag the .ovpn file into the app. Confirm the import.", "Select the imported profile and connect. Approve Windows' VPN permission if prompted."]],
    macos: ["macOS", ["Install OpenVPN Connect for macOS from the official download page.", "Download your profile above, then drag the .ovpn file into OpenVPN Connect or use its Upload File option. Confirm the import.", "Connect using the imported profile. Approve the macOS VPN configuration permission if prompted."]],
    android: ["Android", ["Install the official OpenVPN Connect app from Google Play.", "Download your profile above. In OpenVPN Connect, add a profile and choose Upload File. Select the .ovpn file from Downloads and confirm the import.", "Connect using the imported profile and approve Android's VPN connection request."]],
    ios: ["iPhone / iPad", ["Install the official OpenVPN Connect app from the App Store.", "Download your profile above. Find the .ovpn file in Files / Downloads, then share it with OpenVPN Connect; alternatively use the app's file import. Confirm the import.", "Connect using the imported profile and allow the VPN configuration when iOS or iPadOS asks."]],
    linux: ["Linux", ["Install a compatible OpenVPN client using your distribution's package manager or OpenVPN's official Linux instructions.", "Import the downloaded .ovpn file in your client's file import or Network / VPN settings. If it does not support saved login, use Download without saved login and enter your VPN credentials in the client.", "Start the imported connection. DNS and VPN permissions depend on your Linux distribution and client."]],
    other: ["Another device", ["Install a trusted OpenVPN-compatible client for your device.", "Import the downloaded .ovpn file using the client's file import. If saved login is unsupported, use Download without saved login and enter your VPN credentials.", "Connect using the imported profile. Follow your client's instructions for VPN permissions."]],
  };
  let generation = null, serial = 0, controller = null, timer = null, metadata = null;
  const memory = new Map();
  const revisionValid = (value) => typeof value === "string" && /^[a-f0-9]{64}$/u.test(value);
  const accountValid = (value) => typeof value === "string" && value.length > 0 && value.length <= 128 && !/[\u0000-\u001f\u007f]/u.test(value);
  const storageKey = (id) => "vpn-portal-profile-revision:" + encodeURIComponent(id);
  const read = (id) => { try { return localStorage.getItem(storageKey(id)) || memory.get(id); } catch { return memory.get(id); } };
  const write = (id, value) => { memory.set(id, value); try { localStorage.setItem(storageKey(id), value); } catch { /* Per-page markers still work. */ } };
  const active = () => generation !== null && typeof currentRole !== "undefined" && currentRole === "client"
    && typeof portalGeneration !== "undefined" && portalGeneration === generation;

  function detectedPlatform() {
    const agent = navigator.userAgent || "";
    const platform = navigator.userAgentData?.platform || navigator.platform || "";
    if (/Android/iu.test(agent)) return "android";
    if (/iPad|iPhone|iPod/iu.test(agent) || (/Mac/iu.test(platform) && navigator.maxTouchPoints > 1)) return "ios";
    if (/Win/iu.test(platform + agent)) return "windows";
    if (/Mac/iu.test(platform + agent)) return "macos";
    if (/Linux/iu.test(platform + agent)) return "linux";
    return "other";
  }
  function renderGuide() {
    const platform = Object.hasOwn(guides, picker.value) ? picker.value : "other";
    const [label, instructions] = guides[platform];
    steps.replaceChildren();
    for (const instruction of instructions) {
      const item = document.createElement("li"); item.textContent = instruction; steps.append(item);
    }
    hint.textContent = "Instructions for " + label + ". Choose another device above if needed.";
    guideLink.href = platform === "linux"
      ? "https://openvpn.net/as-docs/tutorials/tutorial--connect-with-linux/"
      : "https://openvpn.net/connect-docs/import-profile/";
  }
  function renderFreshness() {
    if (!active() || !metadata) return;
    const last = read(metadata.account_id);
    freshness.hidden = false;
    if (revisionValid(last) && last !== metadata.profile_revision) {
      freshness.dataset.state = "updated";
      freshness.textContent = "Your profile has changed. Download it again and replace the old imported profile in your VPN app.";
    } else if (last === metadata.profile_revision) {
      freshness.dataset.state = "current";
      freshness.textContent = "The last profile prepared on this browser matches the current settings. Import it in your VPN app to use it; this portal cannot verify import.";
    } else {
      freshness.dataset.state = "new";
      freshness.textContent = "Download your current profile, then follow the steps below. This browser has no previous profile download recorded.";
    }
  }
  function reset() {
    generation = null; serial++; controller?.abort(); controller = null; metadata = null;
    if (timer !== null) clearInterval(timer); timer = null;
    panel.hidden = true; freshness.hidden = true; freshness.textContent = "";
    checkButton.disabled = false;
  }
  async function refresh() {
    if (!active() || document.hidden) return;
    const request = ++serial, expectedGeneration = generation;
    controller?.abort(); const ownController = new AbortController(); controller = ownController;
    const current = () => active() && generation === expectedGeneration && serial === request;
    checkButton.disabled = true;
    try {
      const response = await fetch("/api/me/onboarding", { cache: "no-store", signal: ownController.signal });
      if (!current()) return;
      if (!response.ok) throw new Error("metadata unavailable");
      const value = await response.json();
      if (!current()) return;
      if (!accountValid(value.account_id) || !revisionValid(value.profile_revision)) throw new Error("metadata invalid");
      if (metadata && metadata.account_id !== value.account_id) { reset(); return; }
      metadata = { account_id: value.account_id, profile_revision: value.profile_revision };
      renderFreshness();
    } catch {
      if (!current()) return;
      freshness.hidden = false; freshness.dataset.state = "unknown";
      freshness.textContent = "Profile updates could not be checked. Try Check for updates again, or use Download profile to request the current file.";
    } finally {
      if (current()) { controller = null; checkButton.disabled = false; }
    }
  }
  function show(session) {
    reset(); if (session?.role !== "client") return;
    generation = portalGeneration; panel.hidden = false;
    picker.value = detectedPlatform(); renderGuide();
    void refresh(); timer = setInterval(() => void refresh(), 60000);
  }
  function downloaded(revision, accountId) {
    if (!active() || !revisionValid(revision) || !accountValid(accountId)) return;
    if (metadata && metadata.account_id !== accountId) return;
    write(accountId, revision);
    renderFreshness(); void refresh();
  }
  picker.addEventListener("change", renderGuide);
  checkButton.addEventListener("click", () => void refresh());
  document.addEventListener("visibilitychange", () => { if (!document.hidden) void refresh(); });
  globalThis.portalOnboarding = { show, reset, downloaded };
  if (typeof currentRole !== "undefined" && currentRole === "client") show({ role: "client" });
})();
