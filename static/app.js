const signInForm = document.querySelector("#signin-form");
const setupForm = document.querySelector("#setup-form");
const statusMessage = document.querySelector("#setup-status");
const authCard = document.querySelector("#auth-card");
const portalCard = document.querySelector("#portal-card");
const accountLabel = document.querySelector("#account-label");
const noticeTitle = document.querySelector("#notice-title");
const noticeCopy = document.querySelector("#notice-copy");
const noticeDiagnose = document.querySelector("#notice-diagnose");
const signoutButton = document.querySelector("#signout-button");
const routerSummary = document.querySelector("#router-summary");
const openVpnSetupPanel = document.querySelector("#openvpn-setup-panel");
const openVpnSetupState = document.querySelector("#openvpn-setup-state");
const openVpnSetupCopy = document.querySelector("#openvpn-setup-copy");
const openVpnSetupActionsPanel = document.querySelector("#openvpn-setup-actions-panel");
const openVpnSetupActions = document.querySelector("#openvpn-setup-actions");
const openVpnSetupConflictsPanel = document.querySelector("#openvpn-setup-conflicts-panel");
const openVpnSetupConflicts = document.querySelector("#openvpn-setup-conflicts");
const openVpnSetupNotesPanel = document.querySelector("#openvpn-setup-notes-panel");
const openVpnSetupNotes = document.querySelector("#openvpn-setup-notes");
const refreshOpenVpnSetupButton = document.querySelector("#refresh-openvpn-setup");
const applyOpenVpnSetupButton = document.querySelector("#apply-openvpn-setup");
const routerModel = document.querySelector("#router-model");
const routerVersion = document.querySelector("#router-version");
const routerUptime = document.querySelector("#router-uptime");
const serverList = document.querySelector("#server-list");
const serverReadiness = document.querySelector("#server-readiness");
const userList = document.querySelector("#user-list");
const sessionCount = document.querySelector("#session-count");
const liveSessionList = document.querySelector("#live-session-list");
const sessionUsageState = document.querySelector("#session-usage-state");
const sessionUpdatedAt = document.querySelector("#session-updated-at");
const sessionTotalTraffic = document.querySelector("#session-total-traffic");
const sessionTrafficUsers = document.querySelector("#session-traffic-users");
const historyButton = document.querySelector("#load-history");
const historyList = document.querySelector("#history-list");
const historyStatus = document.querySelector("#history-status");
const historyFilters = document.querySelector("#history-filters");
const historyAction = document.querySelector("#history-action");
const historyOutcome = document.querySelector("#history-outcome");
const historyUsername = document.querySelector("#history-username");
const historyFrom = document.querySelector("#history-from");
const historyUntil = document.querySelector("#history-until");
const exportHistoryButton = document.querySelector("#export-history");
const usageFilters = document.querySelector("#usage-filters");
const usageDays = document.querySelector("#usage-days");
const usageUser = document.querySelector("#usage-user");
const loadUsageButton = document.querySelector("#load-usage");
const usageStatus = document.querySelector("#usage-status");
const usageCoverage = document.querySelector("#usage-coverage");
const usageChart = document.querySelector("#usage-chart");
const usageUsers = document.querySelector("#usage-users");
const usageDaily = document.querySelector("#usage-daily");
const loadMoreHistoryButton = document.querySelector("#load-more-history");
const userProfileDialog = document.querySelector("#user-profile-dialog");
const userProfileForm = document.querySelector("#user-profile-form");
const userProfileSelect = document.querySelector("#user-profile-select");
const userProfileDialogCopy = document.querySelector("#user-profile-dialog-copy");
const userProfileStatus = document.querySelector("#user-profile-status");
const editUserPasswordButton = document.querySelector("#edit-user-password");
const toggleUserStateButton = document.querySelector("#toggle-user-state");
const deleteEditorUserButton = document.querySelector("#delete-editor-user");
const closeUserEditorButton = document.querySelector("#cancel-user-profile");
const saveUserProfileButton = document.querySelector("#save-user-profile");
const userPasswordForm = document.querySelector("#user-password-form");
const userPasswordDialogCopy = document.querySelector("#user-password-dialog-copy");
const userPasswordStatus = document.querySelector("#user-password-status");
const disconnectUserButton = document.querySelector("#disconnect-user");
const disconnectOnSuspend = document.querySelector("#disconnect-on-suspend");
const disconnectOnPassword = document.querySelector("#disconnect-on-password");
const userExpiryForm = document.querySelector("#user-expiry-form");
const userExpiryInput = document.querySelector("#user-expiry-input");
const sidebar = document.querySelector("#sidebar");
const mobileNavToggle = document.querySelector("#mobile-nav-toggle");
const mobileNavCurrent = document.querySelector("#mobile-nav-current");
const sidebarNav = document.querySelector("#sidebar-nav");
const workspaceTabs = document.querySelector("#workspace-tabs");
const contentToolbar = document.querySelector("#content-toolbar");
const portalTitle = document.querySelector("#portal-title");
const viewTitle = document.querySelector("#view-title");
const toolbarHint = document.querySelector("#toolbar-hint");
const sidebarStatus = document.querySelector("#sidebar-status");
const sidebarStatusLabel = document.querySelector("#sidebar-status-label");
const userCount = document.querySelector("#user-count");
const portalNotice = document.querySelector("#portal-notice");
const clientProfilePanel = document.querySelector("#client-profile-panel");
const clientProfileDownloadButton = document.querySelector("#client-profile-download");
const clientProfileStatus = document.querySelector("#client-profile-status");
const clientDevicePanel = document.querySelector("#client-device-panel");
const clientDevicesStatus = document.querySelector("#client-devices-status");
const clientDeviceList = document.querySelector("#client-device-list");
const clientDeviceTableWrap = document.querySelector("#client-device-panel .users-table-wrap");
const routerLed = document.querySelector(".router-led");
const routerConnectionLabel = document.querySelector("#router-connection-label");
const footerStatus = document.querySelector("#footer-status");
const footerStatusCopy = document.querySelector("#footer-status-copy");
const viewPanels = document.querySelectorAll("[data-view-panel]");
const viewButtons = document.querySelectorAll("[data-view]");
const addUserButton = document.querySelector("#add-user-button");
const userForm = document.querySelector("#user-form");
const cancelUserButton = document.querySelector("#cancel-user-button");
const usersStatus = document.querySelector("#users-status");
let csrfToken = null;
let inventoryTimer = null;
let activeView = "overview";
let currentRole = null;
function isAdminRole(role = currentRole) { return ["owner", "operator", "viewer"].includes(role); }
function canManageUsers() { return ["owner", "operator"].includes(currentRole); }
let portalGeneration = 0;
let inventoryRequestId = 0;
let createUserRequestId = 0;
let createUserPending = false;
let profileDownloadController = null;
let ovpnServerReady = false;
let openDevicesUsername = null;
let profileEditingUsername = null;
let passwordEditingUsername = null;
let editorEnabled = null;
let editorSerial = 0;
let editorAccountId = null;
let editorIdentityVerified = true;
let historyCursor = null;
let historyRequestId = 0;
let historyHasMore = false;
let historyFilterKey = "";
let usageRequestId = 0;
let exportRequestId = 0;

const messages = {
  vpn_user_password_updated_disconnect_unverified: "The password was updated and new profile downloads use it, but disconnecting active sessions could not be verified. Do not retry the password change just to disconnect: refresh and use Disconnect sessions.",
  vpn_user_expired: "This account has expired. Clear or extend its expiry before activating it.",
  vpn_user_expiry_invalid: "Choose a future expiry time, or clear the field for no expiry.",
  credentials_invalid: "Email, username, or password is incorrect.",
  too_many_attempts: "Too many sign-in attempts. Try again in 15 minutes.",
  csrf_token_invalid: "This form expired. Please try again.",
  password_length_invalid: "Use a password between 12 and 127 printable ASCII characters.",
  passwords_do_not_match: "The passwords do not match.",
  setup_token_invalid: "The setup token is incorrect.",
  owner_already_exists: "The owner account is already set up. Sign in instead.",
  setup_unavailable: "Owner setup is unavailable. Ask the network owner for help.",
  setup_status_unavailable: "Portal setup could not be checked. Try again shortly.",
  session_unavailable: "Sign-in is temporarily unavailable. Try again shortly.",
  sign_in_unavailable: "Sign-in is temporarily unavailable. Try again shortly.",
  vpn_user_exists: "That username or email is already in use.",
  vpn_username_invalid: "Use 1–27 letters, numbers, dots, underscores, or hyphens for the username.",
  vpn_email_invalid: "Enter a valid email address.",
  vpn_user_not_found: "That VPN user no longer exists.",
  vpn_user_devices_active: "Revoke this user's devices before deleting the VPN account.",
  vpn_user_routeros_mismatch: "RouterOS user state changed. No account was deleted; refresh and review it.",
  vpn_user_delete_unverified: "RouterOS could not verify the deletion. The user remains unavailable until state is checked.",
  vpn_user_disconnect_unverified: "RouterOS could not verify that every active VPN session was disconnected. Refresh the user list to check the account state and retry the disconnect.",
  vpn_user_partial_state: "The RouterOS change needs owner review before this account can be used.",
  vpn_user_operation_in_progress: "Another operation is already changing this user. Try again shortly.",
  vpn_user_state_unverified: "RouterOS did not confirm the user's state change. Refresh and review the current status.",
  vpn_user_profile_unverified: "RouterOS did not confirm the selected profile. Refresh the user list and review the current profile.",
  vpn_profile_invalid: "Choose a profile that currently exists on RouterOS.",
  vpn_user_password_unverified: "The password change could not be fully confirmed. Check the user state before retrying.",
  ovpn_server_not_ready: "The RouterOS OpenVPN server is not ready for a verified client profile.",
  routeros_readback_failed: "RouterOS did not confirm the new user. The portal did not report success.",
  vpn_user_unavailable: "The VPN user could not be saved. Try again after checking the router.",
  routeros_unavailable: "RouterOS is unavailable. No verified change was made.",
  device_name_invalid: "Use a device name of 1–64 characters without control characters.",
  device_issuance_unavailable: "Device profile issuance is not available until RouterOS signing is verified.",
  device_issue_unverified: "Issuance is still being reconciled. Retry this same request; do not start another device.",
  device_pending_exists: "Another device issue is still being reconciled. Resolve it before adding another device.",
  device_operation_in_progress: "A device operation is still being reconciled. Check the device list and retry after it finishes.",
  device_idempotency_conflict: "This request key is already tied to a different device name. Refresh the device list before retrying.",
  device_profile_unavailable: "The device profile is not available yet. Keep this request and retry after storage is checked.",
  profile_storage_unavailable: "Secure profile storage could not be verified. Keep this request and retry after storage is checked.",
  device_revocation_unavailable: "Device revocation is not available until RouterOS certificate revocation is verified.",
  certificate_revocation_not_ready: "RouterOS certificate revocation and CRL delivery are not verified yet.",
  device_revoke_unverified: "Revocation could not be verified. The profile remains unavailable while RouterOS is checked.",
  device_not_found: "That device no longer exists.",
  vpn_device_not_found: "That device no longer exists.",
  openvpn_setup_not_configured: "OpenVPN setup values are missing from the portal configuration.",
  openvpn_setup_plan_stale: "RouterOS changed since this plan was prepared. Review the refreshed plan before applying it.",
  openvpn_setup_conflict: "The router has a conflicting OpenVPN object or network. Review it before changing anything.",
  openvpn_setup_plan_not_applicable: "This setup plan cannot be applied in its current state.",
  openvpn_setup_certificate_unverified: "The selected RouterOS certificate did not verify for this VPN hostname.",
  openvpn_setup_apply_uncertain: "RouterOS did not confirm every setup change. Refresh the plan and inspect the router state.",
  openvpn_setup_readback_failed: "RouterOS readback did not confirm the requested setup.",
};

function setFormEnabled(form, enabled) {
  for (const control of form.querySelectorAll("input, select, textarea, button")) {
    control.disabled = !enabled;
  }
}

function setStatus(message, state = "info") {
  statusMessage.textContent = message;
  statusMessage.dataset.state = state;
}

async function responseJson(response) {
  try {
    return await response.json();
  } catch {
    return {};
  }
}

function setUsersStatus(message, state = "info") {
  usersStatus.textContent = message;
  usersStatus.dataset.state = state;
}

function formatBytes(bytes) {
  let count;
  if (typeof bytes === "bigint" && bytes >= 0n) count = bytes;
  else if (typeof bytes === "string" && /^[0-9]{1,20}$/u.test(bytes)) count = BigInt(bytes);
  else if (Number.isSafeInteger(bytes) && bytes >= 0) count = BigInt(bytes);
  else return "Unavailable";
  const units = ["B", "KB", "MB", "GB", "TB", "PB", "EB"];
  let divisor = 1n;
  let unit = 0;
  while (count >= divisor * 1000n && unit < units.length - 1) {
    divisor *= 1000n;
    unit += 1;
  }
  if (unit === 0) return count.toString() + " B";
  const hundredths = (count * 100n + divisor / 2n) / divisor;
  return (hundredths / 100n) + "." + (hundredths % 100n).toString().padStart(2, "0") + " " + units[unit];
}

function parseSessionCounter(value) {
  let count;
  if (typeof value === "string" && /^[0-9]{1,20}$/u.test(value)) count = BigInt(value);
  else if (Number.isSafeInteger(value) && value >= 0) count = BigInt(value);
  else return null;
  return count <= 18446744073709551615n ? count : null;
}

function renderSessionTraffic(sessions) {
  const totals = { upload: 0n, download: 0n, uploadKnown: true, downloadKnown: true };
  const byUser = new Map();
  for (const session of sessions) {
    const username = typeof session.username === "string" && session.username.trim()
      ? session.username
      : "Unknown user";
    let user = byUser.get(username);
    if (!user) {
      user = { sessions: 0, upload: 0n, download: 0n, uploadKnown: true, downloadKnown: true };
      byUser.set(username, user);
    }
    user.sessions += 1;
    const upload = parseSessionCounter(session.upload_bytes);
    const download = parseSessionCounter(session.download_bytes);
    if (upload === null) { user.uploadKnown = false; totals.uploadKnown = false; }
    else { user.upload += upload; totals.upload += upload; }
    if (download === null) { user.downloadKnown = false; totals.downloadKnown = false; }
    else { user.download += download; totals.download += download; }
  }
  sessionTotalTraffic.textContent = sessions.length
    ? "All active sessions · Uploaded " + (totals.uploadKnown ? formatBytes(totals.upload) : "Unavailable")
      + " · Downloaded " + (totals.downloadKnown ? formatBytes(totals.download) : "Unavailable")
    : "All active sessions · Uploaded 0 B · Downloaded 0 B";
  sessionTrafficUsers.replaceChildren();
  if (!byUser.size) {
    const row = document.createElement("tr");
    const cell = document.createElement("td");
    cell.colSpan = 4;
    cell.textContent = "No active VPN traffic.";
    row.append(cell);
    sessionTrafficUsers.append(row);
  } else {
    for (const [username, user] of byUser) {
      const row = document.createElement("tr");
      const name = document.createElement("td");
      const count = document.createElement("td");
      const upload = document.createElement("td");
      const download = document.createElement("td");
      name.textContent = username;
      count.textContent = String(user.sessions);
      upload.textContent = user.uploadKnown ? formatBytes(user.upload) : "Unavailable";
      download.textContent = user.downloadKnown ? formatBytes(user.download) : "Unavailable";
      row.append(name, count, upload, download);
      sessionTrafficUsers.append(row);
    }
  }
  sessionUsageState.textContent = sessions.some(session =>
    parseSessionCounter(session.upload_bytes) === null || parseSessionCounter(session.download_bytes) === null)
    ? "Some counters unavailable"
    : "Live tunnel counters";
  sessionUsageState.dataset.state = sessions.some(session =>
    parseSessionCounter(session.upload_bytes) === null || parseSessionCounter(session.download_bytes) === null)
    ? "unknown"
    : "ready";
}

function setActiveView(view) {
  if (!isAdminRole() || !["overview", "users", "groups", "stats", "history", "policies", "health", "connections", "notifications", "themes", "api"].includes(view)) return;
  if (["notifications", "api"].includes(view) && currentRole !== "owner") return;
  activeView = view;
  const activeNavButton = sidebarNav.querySelector(`[data-view="${view}"]`);
  if (activeNavButton) mobileNavCurrent.textContent = activeNavButton.querySelector("span").textContent;
  for (const panel of viewPanels) panel.hidden = panel.dataset.viewPanel !== view;
  for (const button of viewButtons) {
    const active = button.dataset.view === view;
    button.classList.toggle("is-active", active);
    if (active) button.setAttribute("aria-current", "page");
    else button.removeAttribute("aria-current");
  }
  const isUsers = view === "users";
  viewTitle.textContent = { overview: "Overview", users: "VPN users", groups: "Groups & notes", stats: "Stats", history: "History", policies: "Policies", health: "Health & Diagnostics", connections: "Connections", notifications: "Telegram notifications", themes: "Themes", api: "API access" }[view];
  toolbarHint.textContent = { overview: "Router summary", users: "Live RouterOS list", groups: "Private user organization", stats: "Refreshes every 15 seconds", history: "Portal activity", policies: "Reusable access limits", health: "Read-only component checks", connections: "Observed VPN sessions", notifications: "Private Telegram alerts", themes: "Personalize this browser", api: "Scoped integration tokens" }[view];
  addUserButton.hidden = !isUsers || !canManageUsers();
  addUserButton.disabled = !canManageUsers() || (isUsers && !ovpnServerReady);
  if (view === "history") void loadHistory(true);
  if (view === "stats") void loadUsage();
  if (view === "policies") void globalThis.portalPolicies?.open();
  if (view === "health") void globalThis.portalHealth?.open();
  if (view === "connections") void globalThis.portalConnections?.open();
  if (view === "groups") void globalThis.portalGroups?.open();
  if (view === "notifications") void globalThis.portalTelegram?.open();
  if (view === "api") void globalThis.portalApi?.open();
}

noticeDiagnose.addEventListener("click", () => setActiveView("health"));

function setServerReadiness(ready, label, state, message) {
  ovpnServerReady = ready;
  addUserButton.disabled = !canManageUsers() || (activeView === "users" && !ready);
  addUserButton.title = ready ? "" : message;
  serverReadiness.textContent = label;
  serverReadiness.dataset.state = state;
  if (!ready && isAdminRole()) {
    if (!userForm.hidden) {
      resetCreateUserForm();
      addUserButton.hidden = !canManageUsers() || activeView !== "users";
    }
    setUsersStatus(message, "error");
    usersStatus.dataset.readiness = "blocked";
  } else if (ready && usersStatus.dataset.readiness === "blocked") {
    setUsersStatus("");
    delete usersStatus.dataset.readiness;
  }
}

for (const button of viewButtons) {
  button.addEventListener("click", () => setActiveView(button.dataset.view));
}

function closeMobileNav() {
  mobileNavToggle.setAttribute("aria-expanded", "false");
}
mobileNavToggle.addEventListener("click", () => {
  mobileNavToggle.setAttribute("aria-expanded", String(mobileNavToggle.getAttribute("aria-expanded") !== "true"));
});
sidebarNav.addEventListener("click", (event) => {
  if (event.target.closest("button")) closeMobileNav();
});
document.addEventListener("click", (event) => {
  if (!sidebar.contains(event.target)) closeMobileNav();
});
document.addEventListener("keydown", (event) => {
  if (event.key === "Escape" && mobileNavToggle.getAttribute("aria-expanded") === "true") {
    closeMobileNav();
    mobileNavToggle.focus();
  }
});

clientProfileDownloadButton.addEventListener("click", () => void downloadClientProfile());
document.querySelector("#client-profile-download-manual")?.addEventListener("click", (event) => {
  event.preventDefault();
  void downloadClientProfile(false);
});
refreshOpenVpnSetupButton.addEventListener("click", () => void refreshOpenVpnSetup());

applyOpenVpnSetupButton.addEventListener("click", () => void applyOpenVpnSetup());

function setRouterState(state, label) {
  sidebarStatus.dataset.state = state;
  sidebarStatusLabel.textContent = label;
  routerLed.dataset.state = state;
  routerConnectionLabel.textContent = state === "ready"
    ? "Connected"
    : state === "error"
      ? "Unavailable"
      : label.toLowerCase().includes("checking")
        ? "Checking"
        : "Not checked";
}

function setFooterStatus(state, message) {
  footerStatus.dataset.state = state;
  footerStatusCopy.textContent = message;
}

function formatByteCount(value) {
  let bytes;
  if (typeof value === "string" && /^[0-9]{1,20}$/u.test(value)) {
    bytes = BigInt(value);
  } else if (Number.isSafeInteger(value) && value >= 0) {
    bytes = BigInt(value);
  } else {
    return "—";
  }
  if (bytes > 18446744073709551615n) return "—";
  const terabytes = bytes >= 1000000000000n;
  const divisor = terabytes ? 1000000000000n : 1000000000n;
  const hundredths = (bytes * 100n + divisor / 2n) / divisor;
  return (hundredths / 100n) + "." + (hundredths % 100n).toString().padStart(2, "0")
    + (terabytes ? " TB" : " GB");
}

function renderRouterFooter(router) {
  const cpu = router.cpu_usage_percent;
  const used = router.memory_used_bytes;
  const total = router.memory_total_bytes;
  const cpuCopy = Number.isInteger(cpu) && cpu >= 0 && cpu <= 100 ? cpu + "%" : "—";
  const memoryCopy = Number.isSafeInteger(used) && Number.isSafeInteger(total)
    && used >= 0 && total > 0 && used <= total
    ? Math.round(used / 1048576) + " / " + Math.round(total / 1048576) + " MiB (" + Math.round(used / total * 100) + "%)"
    : "—";
  const uptime = typeof router.uptime === "string" && router.uptime.trim() ? router.uptime : "—";
  setFooterStatus("ready", "");
  for (const [label, value] of [
    ["", (router.model || "MikroTik router") + " · " + (router.version || "RouterOS version unknown")],
    ["CPU", cpuCopy],
    ["RAM", memoryCopy],
    ["Tx/Rx Bytes", formatByteCount(router.wan_tx_bytes) + " / " + formatByteCount(router.wan_rx_bytes)],
    ["Uptime", uptime],
  ]) {
    const item = document.createElement("span");
    item.className = label ? "statusbar-item" : "statusbar-item statusbar-identity";
    if (label === "Tx/Rx Bytes") {
      item.className += " statusbar-wan";
      item.title = "WAN interface cumulative bytes reported by RouterOS, since its counters were reset.";
    }
    if (label) {
      const name = document.createElement("span");
      name.className = "statusbar-metric-label";
      name.textContent = label;
      item.append(name);
    }
    const reading = document.createElement("span");
    if (label === "Tx/Rx Bytes") reading.className = "statusbar-wan-reading";
    reading.textContent = value;
    item.append(reading);
    footerStatusCopy.append(item);
  }
}

function clearOwnerFeatureState() {
  globalThis.portalGroups?.reset();
  globalThis.portalTelegram?.reset();
  globalThis.portalApi?.reset();
  globalThis.portalHealth?.reset();
  globalThis.portalConnections?.reset();
  resetCreateUserForm();
  globalThis.portalAdministrators?.reset();
  globalThis.portalPolicies?.reset();
  usageRequestId++;
  exportRequestId++;
  usageUsers.replaceChildren();
  usageDaily.replaceChildren();
  usageChart.replaceChildren();
  usageUser.replaceChildren();
  const allUsers = document.createElement("option");
  allUsers.value = "";
  allUsers.textContent = "All users";
  usageUser.append(allUsers);
  usageFilters.reset();
  usageCoverage.textContent = "";
  usageStatus.textContent = "Usage has not been loaded.";
  usageStatus.dataset.state = "info";
  loadUsageButton.disabled = false;
  exportHistoryButton.disabled = false;
  historyRequestId++;
  historyFilterKey = "";
  historyCursor = null;
  historyHasMore = false;
  historyList.replaceChildren();
  historyList.hidden = true;
  historyFilters.reset();
  historyFilters.hidden = true;
  historyStatus.textContent = "";
  historyStatus.dataset.state = "info";
  historyButton.textContent = "View history";
  historyButton.disabled = false;
  loadMoreHistoryButton.hidden = true;
  loadMoreHistoryButton.disabled = false;
  liveSessionList.replaceChildren();
  sessionTrafficUsers.replaceChildren();
  sessionCount.textContent = "";
  sessionUpdatedAt.textContent = "Last updated —";
  sessionTotalTraffic.textContent = "Traffic totals unavailable.";
  sessionUsageState.textContent = "Waiting for RouterOS";
  sessionUsageState.dataset.state = "unknown";
  userProfileDialog.close();
  resetVpnUserEditor();
}

function resetCreateUserForm() {
  createUserRequestId++;
  createUserPending = false;
  userForm.reset();
  userForm.hidden = true;
  setFormEnabled(userForm, true);
  addUserButton.hidden = true;
  setUsersStatus("");
}

async function initializePortal() {
  closeMobileNav();
  globalThis.portalOnboarding?.reset();
  portalGeneration++;
  clearOwnerFeatureState();
  globalThis.portalBulkUsers?.reset();
  cancelClientProfileDownload();
  csrfToken = null;
  currentRole = null;
  openDevicesUsername = null;
  userList.replaceChildren();
  setRouterState("unknown", "RouterOS not checked");
  document.body.classList.remove("owner-mode");
  signInForm.hidden = true;
  setupForm.hidden = true;
  authCard.hidden = false;
  portalCard.hidden = true;
  clientProfilePanel.hidden = true;
  clientDevicePanel.hidden = true;
  sidebar.hidden = true;
  workspaceTabs.hidden = true;
  contentToolbar.hidden = true;
  signoutButton.hidden = true;
  routerSummary.hidden = true;
  if (inventoryTimer) {
    clearInterval(inventoryTimer);
    inventoryTimer = null;
  }
  setFormEnabled(signInForm, false);
  setFormEnabled(setupForm, false);
  setStatus("Checking portal status…");
  setFooterStatus("unknown", "Portal status checking");

  try {
    const setupResponse = await fetch("/api/setup", { cache: "no-store" });
    if (!setupResponse.ok) throw new Error("setup_status_unavailable");
    const setup = await responseJson(setupResponse);

    if (setup.setup_required) {
      setupForm.hidden = false;
      setFormEnabled(setupForm, true);
      setStatus("Create the owner account to finish setup.");
      setFooterStatus("ready", "Portal ready · owner setup required");
      return;
    }

    const sessionResponse = await fetch("/api/session", { cache: "no-store" });
    if (!sessionResponse.ok) throw new Error("session_unavailable");
    const session = await responseJson(sessionResponse);
    csrfToken = session.csrf_token;
    if (session.authenticated) {
      showPortal(session);
      if (isAdminRole(session.role)) {
        await refreshInventory();
        inventoryTimer = setInterval(refreshInventory, 15000);
      } else if (session.role === "client") {
        await refreshClientStatus();
        await refreshClientDevices();
        inventoryTimer = setInterval(refreshClientStatus, 15000);
      }
      return;
    }

    authCard.hidden = false;
    portalCard.hidden = true;
    signInForm.hidden = false;
    setFormEnabled(signInForm, true);
    setStatus("Sign in with your owner or client account.");
    setFooterStatus("ready", "Portal ready");
  } catch (error) {
    const code = error instanceof Error ? error.message : "";
    setStatus(messages[code] || "Portal is unavailable. Try again shortly.", "error");
    setFooterStatus("error", "Portal unavailable · check connection");
  }
}

function showPortal(session) {
  globalThis.portalOnboarding?.reset();
  portalGeneration++;
  clearOwnerFeatureState();
  globalThis.portalBulkUsers?.reset();
  cancelClientProfileDownload();
  authCard.hidden = true;
  portalCard.hidden = false;
  const isOwner = isAdminRole(session.role);
  currentRole = session.role;
  document.querySelector("#open-owner-security").hidden = currentRole !== "owner";
  document.querySelector("#open-administrators").hidden = currentRole !== "owner";
  for (const button of document.querySelectorAll('[data-view="notifications"]')) button.hidden = currentRole !== "owner";
  for (const button of document.querySelectorAll('[data-view="api"]')) button.hidden = currentRole !== "owner";
  document.querySelector(".bulk-bar").hidden = !canManageUsers();
  openVpnSetupPanel.hidden = currentRole !== "owner";
  document.body.classList.toggle("owner-mode", isOwner);
  sidebar.hidden = !isOwner;
  workspaceTabs.hidden = !isOwner;
  contentToolbar.hidden = !isOwner;
  signoutButton.hidden = false;
  routerSummary.hidden = true;
  clientProfilePanel.hidden = isOwner;
  clientProfileDownloadButton.disabled = false;
  clientDevicePanel.hidden = true;
  clientProfileStatus.textContent = "Import into OpenVPN Connect, then connect. Your downloaded file includes your VPN login.";
  clientProfileStatus.dataset.state = "info";
  setRouterState("unknown", isOwner ? "RouterOS status checking" : "RouterOS not checked");
  portalTitle.textContent = isOwner ? "Router management" : "Your VPN connection";
  accountLabel.textContent = isOwner ? (currentRole === "owner" ? "Signed in as the owner" : "Signed in as " + session.user_id + " · " + currentRole) : "Signed in as " + (session.user_id || "VPN client");
  if (isOwner) setActiveView("overview");
  noticeTitle.textContent = isOwner ? "Checking RouterOS connection…" : "Checking VPN connection…";
  noticeDiagnose.hidden = true;
  portalNotice.dataset.state = "unknown";
  noticeCopy.textContent = isOwner
    ? "Reading router status securely."
    : "Checking your OpenVPN connection status.";
  setFooterStatus("unknown", isOwner ? "Router status checking" : "VPN status checking");
  globalThis.portalOnboarding?.show(session);
  if (isOwner) void globalThis.portalPolicies?.open();
  globalThis.portalAdministrators?.reset();
}

async function refreshClientStatus() {
  const generation = portalGeneration;
  const isCurrentClientView = () => currentRole === "client" && generation === portalGeneration;
  if (!isCurrentClientView()) return;
  try {
    const response = await fetch("/api/me/vpn-status", { cache: "no-store" });
    if (!isCurrentClientView()) return;
    if (response.status === 401) {
      await initializePortal();
      return;
    }
    if (!response.ok) throw new Error("routeros_unavailable");
    const status = await responseJson(response);
    if (!isCurrentClientView()) return;
    if (status.connected) {
      noticeTitle.textContent = "VPN connected";
      portalNotice.dataset.state = "ready";
      noticeCopy.textContent = status.uptime
        ? "Connected for " + status.uptime + ". Checked just now."
        : "Your OpenVPN connection is active. Checked just now.";
      setFooterStatus("ready", status.uptime ? "VPN connected · " + status.uptime : "VPN connected");
    } else {
      noticeTitle.textContent = "VPN not connected";
      portalNotice.dataset.state = "offline";
      noticeCopy.textContent = "No active OpenVPN connection for this account. Checked just now.";
      setFooterStatus("offline", "VPN not connected · checked just now");
    }
  } catch {
    if (!isCurrentClientView()) return;
    noticeTitle.textContent = "VPN status unavailable";
    portalNotice.dataset.state = "error";
    noticeCopy.textContent = "Your connection could not be verified. Try again shortly.";
    setFooterStatus("error", "VPN status unavailable · unverified");
  }
}

function cancelClientProfileDownload() {
  profileDownloadController?.abort();
  profileDownloadController = null;
}

async function downloadClientProfile(savedLogin = true) {
  if (currentRole !== "client" || profileDownloadController) return;
  const generation = portalGeneration;
  const controller = new AbortController();
  profileDownloadController = controller;
  const isCurrentClientView = () => currentRole === "client"
    && generation === portalGeneration && profileDownloadController === controller;
  clientProfileDownloadButton.disabled = true;
  clientProfileStatus.dataset.state = "info";
  clientProfileStatus.textContent = "Checking RouterOS and preparing your profile…";
  try {
    const response = await fetch("/api/me/profile", {
      method: savedLogin ? "POST" : "GET",
      headers: savedLogin ? { "x-csrf-token": csrfToken || "" } : {},
      cache: "no-store",
      signal: controller.signal,
    });
    if (!isCurrentClientView()) return;
    if (response.status === 401) {
      await initializePortal();
      return;
    }
    if (!response.ok) {
      const body = await responseJson(response);
      if (!isCurrentClientView()) return;
      const messagesByCode = {
        ovpn_server_not_ready: "The OpenVPN server is not ready yet. Contact the network owner.",
        routeros_unavailable: "RouterOS is unavailable. Try again shortly.",
        profile_unavailable: "Your profile could not be prepared. Try again shortly.",
        profile_credentials_unavailable: "Saved login could not be prepared. Use the profile without saved login, or contact the network owner.",
        profile_credentials_incompatible: "This password needs manual entry in your VPN app. Download the profile without saved login.",
      };
      throw new Error(messagesByCode[body.error] || "Profile download is unavailable. Try again shortly.");
    }

    const blob = await response.blob();
    if (!isCurrentClientView()) return;
    const disposition = response.headers.get("content-disposition") || "";
    const filename = disposition.match(/filename="([A-Za-z0-9._-]+)"/u)?.[1] || "vpn-profile.ovpn";
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = filename;
    link.click();
    globalThis.portalOnboarding?.downloaded(response.headers.get("x-profile-revision"), response.headers.get("x-profile-account-id"));
    setTimeout(() => URL.revokeObjectURL(url), 1000);
    clientProfileStatus.dataset.state = "success";
    clientProfileStatus.textContent = savedLogin
      ? "Ready to import. Open the file in OpenVPN Connect, import it, then connect. Keep this file private: it contains your VPN password."
      : "Profile prepared without saved login. Import it into your OpenVPN client and enter your VPN username and password when requested.";
  } catch (error) {
    if (!isCurrentClientView()) return;
    clientProfileStatus.dataset.state = "error";
    clientProfileStatus.textContent = error instanceof Error
      ? error.message
      : "Profile download is unavailable. Try again shortly.";
  } finally {
    if (isCurrentClientView()) {
      profileDownloadController = null;
      clientProfileDownloadButton.disabled = false;
    }
  }
}

async function refreshClientDevices() {
  const generation = portalGeneration;
  const isCurrentClientView = () => currentRole === "client" && generation === portalGeneration;
  if (!isCurrentClientView()) return;
  try {
    const response = await fetch("/api/me/devices", { cache: "no-store" });
    if (!isCurrentClientView()) return;
    if (response.status === 401) return;
    if (!response.ok) throw new Error("device_list_unavailable");
    const result = await responseJson(response);
    if (!isCurrentClientView()) return;
    const devices = Array.isArray(result.devices) ? result.devices : [];
    clientDeviceList.replaceChildren();
    if (devices.length === 0) {
      clientDevicePanel.hidden = true;
      clientDeviceTableWrap.hidden = true;
      clientDevicesStatus.textContent = "No devices registered.";
    } else {
      clientDevicePanel.hidden = false;
      clientDeviceTableWrap.hidden = false;
      const deviceStatuses = {
        pending: "Issuing…",
        active: "Ready",
        revoking: "Revoking…",
        revoked: "Revoked",
      };
      for (const device of devices) {
        const row = document.createElement("tr");
        const name = document.createElement("td");
        const status = document.createElement("td");
        const added = document.createElement("td");
        const profile = document.createElement("td");
        name.textContent = device.device_name || "VPN device";
        status.textContent = deviceStatuses[device.status] || "Unknown";
        const createdAt = typeof device.created_at === "string" ? device.created_at : "";
        const parsedDate = new Date(createdAt.replace(" ", "T") + "Z");
        added.textContent = createdAt && !Number.isNaN(parsedDate.getTime())
          ? parsedDate.toLocaleDateString()
          : createdAt || "—";
        if (device.status === "active" && device.profile_available === true) {
          const download = document.createElement("a");
          download.className = "device-profile-download";
          download.href = "/api/me/devices/" + encodeURIComponent(device.id) + "/profile";
          download.download = "vpn-profile.ovpn";
          download.textContent = "Download profile";
          download.setAttribute("aria-label", "Download profile for " + (device.device_name || "VPN device"));
          profile.append(download);
        }
        row.append(name, status, added, profile);
        clientDeviceList.append(row);
      }
      clientDevicesStatus.textContent = devices.length === 1
        ? "1 registered device."
        : devices.length + " registered devices.";
    }
    clientDevicesStatus.dataset.state = "ready";
  } catch {
    if (!isCurrentClientView()) return;
    clientDevicePanel.hidden = true;
    clientDeviceList.replaceChildren();
    clientDeviceTableWrap.hidden = true;
    clientDevicesStatus.textContent = "Device list unavailable. Try again shortly.";
    clientDevicesStatus.dataset.state = "error";
  }
}

function formattedDeviceDate(value) {
  if (typeof value !== "string" || value.length === 0) return "Unknown";
  const parsedDate = new Date(value.replace(" ", "T") + "Z");
  return Number.isNaN(parsedDate.getTime())
    ? value
    : parsedDate.toLocaleDateString();
}

function createVpnDeviceCell(labelText, valueText, emphasized = false) {
  const cell = document.createElement("span");
  cell.className = "vpn-device-cell";
  const label = document.createElement("small");
  label.className = "vpn-device-label";
  label.textContent = labelText;
  const value = document.createElement(emphasized ? "strong" : "span");
  value.textContent = valueText;
  cell.append(label, value);
  return cell;
}

function clearOwnerDeviceRows() {
  for (const row of userList.querySelectorAll(".vpn-user-devices-row")) row.remove();
  for (const button of userList.querySelectorAll(".user-devices-button")) {
    button.setAttribute("aria-expanded", "false");
  }
}

async function toggleVpnUserDevices(username, userRow, button) {
  const normalizedUsername = username.toLowerCase();
  if (button.getAttribute("aria-expanded") === "true") {
    userRow.nextElementSibling?.classList.contains("vpn-user-devices-row") && userRow.nextElementSibling.remove();
    button.setAttribute("aria-expanded", "false");
    openDevicesUsername = null;
    return;
  }

  clearOwnerDeviceRows();
  openDevicesUsername = normalizedUsername;
  button.setAttribute("aria-expanded", "true");

  const detailsRow = document.createElement("tr");
  detailsRow.className = "vpn-user-devices-row";
  const detailsCell = document.createElement("td");
  detailsCell.colSpan = 5;
  const panel = document.createElement("div");
  panel.className = "vpn-user-devices";
  const status = document.createElement("p");
  status.className = "vpn-user-devices-status";
  status.setAttribute("role", "status");
  status.textContent = "Verifying RouterOS account and loading devices…";
  const list = document.createElement("ul");
  list.className = "vpn-user-devices-list";
  panel.append(status, list);
  detailsCell.append(panel);
  detailsRow.append(detailsCell);
  userRow.after(detailsRow);

  try {
    const response = await fetch("/api/vpn-users/" + encodeURIComponent(username) + "/devices", { cache: "no-store" });
    if (!response.ok) throw new Error("device_list_unavailable");
    const result = await responseJson(response);
    const devices = Array.isArray(result.devices) ? result.devices : [];
    const issuanceAvailable = result.issuance_available === true;
    const revocationAvailable = result.revocation_available === true;
    list.replaceChildren();
    if (issuanceAvailable) {
      const form = document.createElement("form");
      form.className = "vpn-device-form";
      const label = document.createElement("label");
      label.textContent = "Device name";
      const input = document.createElement("input");
      input.name = "device_name";
      input.type = "text";
      input.autocomplete = "off";
      input.maxLength = 64;
      input.required = true;
      input.placeholder = "For example, Work laptop";
      const submit = document.createElement("button");
      submit.className = "action-button";
      submit.type = "submit";
      submit.textContent = "Add device";
      label.append(input);
      form.append(label, submit);
      form.addEventListener("submit", event => {
        event.preventDefault();
        void createVpnDevice(username, status, form);
      });
      panel.insertBefore(form, status);
    } else {
      const availability = document.createElement("p");
      availability.className = "vpn-device-capability";
      availability.textContent = messages.device_issuance_unavailable;
      panel.insertBefore(availability, status);
    }
    if (!revocationAvailable && devices.some(device => device.status === "active")) {
      const availability = document.createElement("p");
      availability.className = "vpn-device-capability";
      availability.textContent = messages.device_revocation_unavailable;
      panel.insertBefore(availability, status);
    }
    if (devices.length === 0) {
      status.textContent = "No devices registered for this user.";
      status.dataset.state = "ready";
      return;
    }

    const deviceStatuses = {
      pending: "Issuing",
      active: "Ready",
      revoking: "Revoking",
      revoked: "Revoked",
    };
    for (const device of devices) {
      const item = document.createElement("li");
      const name = createVpnDeviceCell("Device", device.device_name || "VPN device", true);
      const state = createVpnDeviceCell("Status", deviceStatuses[device.status] || "Unknown");
      const added = createVpnDeviceCell("Added", formattedDeviceDate(device.created_at));
      const profile = createVpnDeviceCell(
        "Profile",
        device.profile_available === true ? "Ready" : "Unavailable",
      );
      const actions = createVpnDeviceCell(
        "Actions",
        device.status === "active" && !revocationAvailable ? "Unavailable" : "—",
      );
      actions.classList.add("vpn-device-actions");
      if (revocationAvailable && device.status === "active") {
        const revoke = document.createElement("button");
        revoke.className = "delete-button";
        revoke.type = "button";
        revoke.textContent = "Revoke";
        revoke.setAttribute("aria-label", "Revoke device " + (device.device_name || "VPN device"));
        revoke.addEventListener("click", () => {
          void revokeVpnDevice(username, device.id, device.device_name || "VPN device", status);
        });
        actions.lastElementChild.append(revoke);
      }
      item.append(name, state, added, profile, actions);
      list.append(item);
    }
    status.textContent = devices.length === 1 ? "1 registered device." : devices.length + " registered devices.";
    status.dataset.state = "ready";
  } catch {
    list.replaceChildren();
    status.textContent = "Device list could not be verified. Try again shortly.";
    status.dataset.state = "error";
  }
}

async function createVpnDevice(username, status, form) {
  if (!form.reportValidity()) return;
  const input = form.querySelector('input[name="device_name"]');
  if (!input) return;
  const deviceName = input.value.trim();
  if (!deviceName || deviceName.length > 64 || /[\u0000-\u001f\u007f]/u.test(deviceName)) {
    status.textContent = messages.device_name_invalid;
    status.dataset.state = "error";
    return;
  }

  form.dataset.idempotencyKey ||= crypto.randomUUID();
  for (const control of form.querySelectorAll("input, button")) control.disabled = true;
  status.textContent = "Creating the device profile and verifying RouterOS…";
  status.dataset.state = "info";
  try {
    const response = await fetch("/api/vpn-users/" + encodeURIComponent(username) + "/devices", {
      method: "POST",
      headers: {
        "content-type": "application/json",
        "x-csrf-token": csrfToken || "",
        "idempotency-key": form.dataset.idempotencyKey,
      },
      body: JSON.stringify({ device_name: deviceName }),
    });
    const body = await responseJson(response);
    if (!response.ok) throw new Error(body.error || "device_issue_unverified");
    form.dataset.idempotencyKey = "";
    openDevicesUsername = username.toLowerCase();
    setUsersStatus("Device profile issued and verified.", "success");
    await refreshInventory();
  } catch (error) {
    const code = error instanceof Error ? error.message : "";
    status.textContent = messages[code] || "Device issuance could not be verified. Retry the same request after checking its status.";
    status.dataset.state = "error";
    input.disabled = Boolean(form.dataset.idempotencyKey);
    const submit = form.querySelector("button[type=submit]");
    if (submit) {
      submit.disabled = false;
      submit.textContent = form.dataset.idempotencyKey ? "Retry same issue" : "Add device";
    }
    if (code === "csrf_token_invalid") await initializePortal();
  }
}

async function revokeVpnDevice(username, deviceId, deviceName, status) {
  if (!window.confirm("Revoke VPN access for \"" + deviceName + "\"? Its profile will stop being available.")) return;
  status.textContent = "Revoking the device and checking RouterOS…";
  status.dataset.state = "info";
  try {
    const response = await fetch(
      "/api/vpn-users/" + encodeURIComponent(username) + "/devices/" + encodeURIComponent(deviceId),
      { method: "DELETE", headers: { "x-csrf-token": csrfToken || "" } },
    );
    const body = await responseJson(response);
    if (!response.ok) throw new Error(body.error || "device_revoke_unverified");
    openDevicesUsername = username.toLowerCase();
    setUsersStatus("Device revocation verified.", "success");
    await refreshInventory();
  } catch (error) {
    const code = error instanceof Error ? error.message : "";
    setUsersStatus(messages[code] || "Revocation could not be verified. This device remains unavailable while RouterOS is checked.", "error");
    openDevicesUsername = username.toLowerCase();
    await refreshInventory();
    if (code === "csrf_token_invalid") await initializePortal();
  }
}

function renderSetupItems(panel, list, items) {
  list.replaceChildren();
  const values = Array.isArray(items) ? items : [];
  panel.hidden = values.length === 0;
  for (const value of values) {
    const item = document.createElement("li");
    item.textContent = String(value);
    list.append(item);
  }
}

async function refreshOpenVpnSetup() {
  if (currentRole !== "owner") return;
  openVpnSetupPanel.hidden = false;
  refreshOpenVpnSetupButton.disabled = true;
  try {
    const response = await fetch("/api/routeros/openvpn/setup", { cache: "no-store" });
    if (response.status === 401) {
      await initializePortal();
      return;
    }
    const plan = await responseJson(response);
    if (!response.ok) throw new Error(plan.error || "routeros_unavailable");
    renderSetupItems(openVpnSetupActionsPanel, openVpnSetupActions, plan.actions);
    renderSetupItems(openVpnSetupConflictsPanel, openVpnSetupConflicts, plan.conflicts);
    renderSetupItems(openVpnSetupNotesPanel, openVpnSetupNotes, plan.notes);
    applyOpenVpnSetupButton.disabled = plan.applicable !== true || typeof plan.plan_id !== "string";
    applyOpenVpnSetupButton.dataset.planId = plan.plan_id || "";
    openVpnSetupPanel.dataset.state = plan.backend_ready === true ? "ready" : plan.conflicts?.length ? "blocked" : "unknown";
    openVpnSetupState.dataset.state = openVpnSetupPanel.dataset.state;
    openVpnSetupState.textContent = plan.backend_ready === true
      ? "Ready"
      : plan.conflicts?.length
        ? "Review needed"
        : plan.applicable === true
          ? "Plan ready"
          : "Not configured";
    openVpnSetupCopy.dataset.state = plan.backend_ready === true ? "success" : "info";
    openVpnSetupCopy.textContent = plan.backend_ready === true
      ? "The portal verified the RouterOS OpenVPN backend by readback."
      : plan.applicable === true
        ? "Review the changes and safety notes, then apply them to RouterOS."
        : plan.configured === false
          ? "Configure the OpenVPN setup values in the portal environment to prepare a plan."
          : "The plan is blocked until every RouterOS conflict is reviewed.";
  } catch (error) {
    const code = error instanceof Error ? error.message : "";
    openVpnSetupPanel.dataset.state = "blocked";
    openVpnSetupState.dataset.state = "blocked";
    openVpnSetupState.textContent = "Unavailable";
    openVpnSetupCopy.dataset.state = "error";
    openVpnSetupCopy.textContent = messages[code] || "RouterOS setup state could not be verified. No changes were made.";
    applyOpenVpnSetupButton.disabled = true;
    applyOpenVpnSetupButton.dataset.planId = "";
  } finally {
    refreshOpenVpnSetupButton.disabled = false;
  }
}

async function applyOpenVpnSetup() {
  const planId = applyOpenVpnSetupButton.dataset.planId;
  if (!planId || applyOpenVpnSetupButton.disabled) return;
  const confirmed = window.confirm(
    "Apply the reviewed RouterOS OpenVPN setup? This changes only the named portal-owned pool, PPP profile, and OVPN server. It will not change firewall, NAT, routes, certificates, or RouterOS accounts.",
  );
  if (!confirmed) return;
  applyOpenVpnSetupButton.disabled = true;
  refreshOpenVpnSetupButton.disabled = true;
  openVpnSetupCopy.dataset.state = "info";
  openVpnSetupCopy.textContent = "Applying the reviewed plan and verifying RouterOS readback…";
  try {
    const response = await fetch("/api/routeros/openvpn/setup/apply", {
      method: "POST",
      headers: {
        "content-type": "application/json",
        "x-csrf-token": csrfToken || "",
      },
      body: JSON.stringify({ plan_id: planId }),
    });
    const result = await responseJson(response);
    if (!response.ok) throw new Error(result.error || "openvpn_setup_apply_uncertain");
    openVpnSetupCopy.dataset.state = "success";
    openVpnSetupCopy.textContent = result.applied === true
      ? "RouterOS accepted the setup and every managed field passed readback verification."
      : "RouterOS already matched this setup; no changes were needed. The backend is ready.";
    await refreshOpenVpnSetup();
  } catch (error) {
    const code = error instanceof Error ? error.message : "";
    openVpnSetupCopy.dataset.state = "error";
    openVpnSetupCopy.textContent = messages[code] || "The setup could not be confirmed. Refresh the plan and inspect RouterOS before retrying.";
    await refreshOpenVpnSetup();
  } finally {
    refreshOpenVpnSetupButton.disabled = false;
  }
}

async function refreshInventory() {
  const generation = portalGeneration;
  const requestId = ++inventoryRequestId;
  const isCurrentOwnerView = () => isAdminRole() && generation === portalGeneration
    && requestId === inventoryRequestId;
  if (!isCurrentOwnerView()) return;
  try {
    const response = await fetch("/api/routeros/inventory", { cache: "no-store" });
    if (!isCurrentOwnerView()) return;
    if (response.status === 401) {
      await initializePortal();
      return;
    }
    if (!response.ok) throw new Error("routeros_unavailable");
    const inventory = await responseJson(response);
    if (!isCurrentOwnerView()) return;
    const router = inventory.router || {};
    routerModel.textContent = router.model || "MikroTik router";
    routerVersion.textContent = router.version || "Unknown";
    routerUptime.textContent = router.uptime || "Unknown";
    serverList.replaceChildren();
    const servers = Array.isArray(inventory.ovpn_servers) ? inventory.ovpn_servers : [];
    const enabledServers = servers.filter(server => server.enabled === true);
    const hasUnknownServerState = servers.some(server => server.enabled !== true && server.enabled !== false);
    const readyServers = servers.filter(server =>
      server.portal_ready === true && server.requires_client_certificate === false);
    const readyServer = !hasUnknownServerState && readyServers.length === 1;
    const readinessLabel = servers.length === 0
      ? "Not configured"
      : hasUnknownServerState
        ? "Unknown"
        : enabledServers.length > 1
          ? "Multiple enabled"
          : enabledServers.length === 0
            ? "Disabled"
            : readyServer
              ? "Ready"
              : "Setup required";
    const readinessState = readyServer ? "ready" : hasUnknownServerState || readinessLabel === "Unknown" ? "unknown" : "blocked";
    const readinessMessage = servers.length === 0
      ? "No OpenVPN server is configured. Add user is unavailable until RouterOS confirms one supported server configuration."
      : readyServer
        ? "RouterOS readback confirms one enabled server with the settings required for portal-managed accounts."
        : "Add user is unavailable until RouterOS confirms one enabled IP-mode server with a server certificate, a PPP profile, password authentication, secure TLS, and a supported cipher.";
    setServerReadiness(readyServer, readinessLabel, readinessState, readinessMessage);
    if (servers.length === 0) {
      const item = document.createElement("li");
      item.textContent = "No OpenVPN server is configured.";
      serverList.append(item);
    } else {
      for (const server of servers) {
        const item = document.createElement("li");
        const state = server.enabled === true
      ? server.portal_ready === true && server.requires_client_certificate === false ? "Ready" : "Setup required"
          : server.enabled === false ? "Disabled" : "State unknown";
        const endpoint = [server.protocol, server.port].filter(Boolean).join(" · ");
        const certificatePolicy = server.requires_client_certificate === true
          ? "Client certificate required"
          : server.requires_client_certificate === false
            ? "Client certificate not required"
            : "Certificate policy unknown";
        const transport = [
          server.mode ? `Mode ${server.mode}` : "",
          server.tls_version ? `TLS ${server.tls_version}` : "",
          server.cipher || "",
          server.auth ? `Auth ${server.auth}` : "",
          server.certificate ? `Certificate ${server.certificate}` : "",
          server.default_profile ? `Profile ${server.default_profile}` : "",
        ].filter(Boolean).join(" · ");
        item.textContent = [server.name || "OpenVPN", state, endpoint, certificatePolicy, transport].filter(Boolean).join(" — ");
        serverList.append(item);
      }
    }
    const sessions = Array.isArray(inventory.active_sessions) ? inventory.active_sessions : [];
    const users = Array.isArray(inventory.vpn_users) ? inventory.vpn_users : [];
    userCount.textContent = String(users.length);
    userCount.hidden = false;
    userList.replaceChildren();
    if (users.length === 0) {
      openDevicesUsername = null;
      const row = document.createElement("tr");
      const cell = document.createElement("td");
      cell.colSpan = 5;
      cell.textContent = "No OpenVPN users found.";
      row.append(cell);
      userList.append(row);
    } else {
      for (const user of users) {
        const row = document.createElement("tr");
        const username = document.createElement("td");
        username.textContent = user.username || "Unknown";
        const profile = document.createElement("td");
        profile.textContent = user.profile || "—";
        const connection = document.createElement("td");
        const connectionLabel = document.createElement("span");
        connectionLabel.className = "user-connection-status";
        connectionLabel.dataset.state = user.active ? "online" : "offline";
        connectionLabel.textContent = user.active ? "Online" : "Offline";
        connection.append(connectionLabel);
        const access = document.createElement("td");
        const enabled = user.enabled === true ? "Enabled" : user.enabled === false ? "Disabled" : "Unknown";
        access.textContent = enabled;
        if (Number.isSafeInteger(user.expires_at)) {
          access.textContent += " · " + (user.expires_at * 1000 <= Date.now() ? "Expired " : "Expires ") + new Date(user.expires_at * 1000).toLocaleString();
        }
        const actions = document.createElement("td");
        if (canManageUsers() && user.managed_by_portal && user.username) {
          const edit = document.createElement("button");
          edit.className = "secondary-button user-action-button";
          edit.type = "button";
          edit.textContent = "Edit";
          edit.setAttribute("aria-label", "Edit VPN user " + user.username);
          edit.addEventListener("click", () => openVpnUserProfileEditor(
            user.username,
            user.profile,
            Array.isArray(inventory.available_profiles) ? inventory.available_profiles : [],
            user.enabled,
            user.expires_at,
          ));
          actions.append(edit);
        } else {
          actions.textContent = "—";
        }
        actions.className = "user-row-actions";
        row.append(username, profile, connection, access, actions);
        userList.append(row);
      }
    }
    globalThis.portalBulkUsers?.inventory(users, inventory.available_profiles || []);
    globalThis.portalGroups?.inventory(users, inventory.available_profiles || []);
    sessionCount.textContent = sessions.length === 1
      ? "1 active VPN connection"
      : sessions.length + " active VPN connections";
    renderSessionTraffic(sessions);
    if (activeView === "stats") void loadUsage();
    sessionUpdatedAt.textContent = "Last updated " + new Date().toLocaleTimeString();
    liveSessionList.replaceChildren();
    if (sessions.length === 0) {
      const empty = document.createElement("li");
      empty.textContent = "No active VPN sessions.";
      liveSessionList.append(empty);
    } else {
      for (const session of sessions) {
        const item = document.createElement("li");
        const usage = "Uploaded " + formatBytes(session.upload_bytes) + " · Downloaded " + formatBytes(session.download_bytes);
        item.textContent = [
          session.username,
          session.service,
          session.address ? "Address " + session.address : "",
          session.caller_id ? "Endpoint " + session.caller_id : "",
          session.uptime ? "Connected " + session.uptime : "",
          session.encoding ? "Encoding " + session.encoding : "",
          usage,
        ].filter(Boolean).join(" · ");
        liveSessionList.append(item);
      }
    }
    noticeTitle.textContent = "RouterOS connection verified";
    noticeDiagnose.hidden = true;
    portalNotice.dataset.state = "ready";
    setRouterState("ready", "RouterOS connected");
    noticeCopy.textContent = "Status checked just now.";
    renderRouterFooter(router);
    routerSummary.hidden = false;
    await refreshOpenVpnSetup();
  } catch {
    if (!isCurrentOwnerView()) return;
    globalThis.portalBulkUsers?.reset();
    setServerReadiness(false, "Unknown", "unknown", "OpenVPN server readiness could not be verified.");
    // History is stored by the portal and remains usable during a router outage.
    routerSummary.hidden = false;
    routerModel.textContent = "Unavailable";
    routerVersion.textContent = "Unavailable";
    routerUptime.textContent = "Unavailable";
    serverList.replaceChildren();
    userList.replaceChildren();
    userCount.textContent = "—";
    sessionCount.textContent = "Live session data unavailable.";
    sessionUpdatedAt.textContent = "Last updated unavailable";
    sessionTotalTraffic.textContent = "Traffic totals unavailable.";
    sessionUsageState.textContent = "Unavailable";
    sessionUsageState.dataset.state = "error";
    sessionTrafficUsers.replaceChildren();
    liveSessionList.replaceChildren();
    const unavailable = document.createElement("li");
    unavailable.textContent = "Live session data unavailable.";
    liveSessionList.append(unavailable);
    noticeTitle.textContent = "RouterOS connection unavailable";
    noticeDiagnose.hidden = false;
    portalNotice.dataset.state = "error";
    setRouterState("error", "RouterOS unavailable");
    noticeCopy.textContent = "The router could not be verified. User management stays unavailable until a secure connection is restored.";
    setFooterStatus("error", "RouterOS unavailable · state unverified");
  }
}

setupForm.addEventListener("submit", async (event) => {
  event.preventDefault();
  if (!setupForm.reportValidity()) return;
  const submit = setupForm.querySelector("button[type=submit]");
  setFormEnabled(setupForm, false);
  setStatus("Setting up the owner account…");
  try {
    const response = await fetch("/api/setup", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        token: setupForm.elements.token.value,
        password: setupForm.elements.password.value,
        password_confirmation: setupForm.elements.password_confirmation.value,
      }),
    });
    const body = await responseJson(response);
    if (!response.ok) throw new Error(body.error || "setup_unavailable");
    setupForm.reset();
    await initializePortal();
  } catch (error) {
    const code = error instanceof Error ? error.message : "";
    setStatus(messages[code] || "Owner setup could not be completed. Try again.", "error");
    setFormEnabled(setupForm, true);
    submit.focus();
  }
});

signInForm.addEventListener("submit", async (event) => {
  event.preventDefault();
  if (!signInForm.reportValidity()) return;
  const submit = signInForm.querySelector("button[type=submit]");
  setFormEnabled(signInForm, false);
  setStatus("Signing in…");
  try {
    const response = await fetch("/api/session", {
      method: "POST",
      headers: {
        "content-type": "application/json",
        "x-csrf-token": csrfToken || "",
      },
      body: JSON.stringify({
        identity: signInForm.elements.identity.value,
        password: signInForm.elements.password.value,
      }),
    });
    const body = await responseJson(response);
    if (!response.ok) throw new Error(body.error || "session_unavailable");
    signInForm.reset();
    csrfToken = body.csrf_token;
    showPortal(body);
    if (isAdminRole(body.role)) {
      await refreshInventory();
      inventoryTimer = setInterval(refreshInventory, 15000);
    } else if (body.role === "client") {
      await refreshClientStatus();
      inventoryTimer = setInterval(refreshClientStatus, 15000);
    }
  } catch (error) {
    const code = error instanceof Error ? error.message : "";
    if (code === "csrf_token_invalid") {
      await initializePortal();
    } else {
      setStatus(messages[code] || "Sign-in failed. Try again shortly.", "error");
      setFormEnabled(signInForm, true);
      submit.focus();
    }
  }
});

signoutButton.addEventListener("click", async () => {
  globalThis.portalOnboarding?.reset();
  signoutButton.disabled = true;
  portalGeneration++;
  clearOwnerFeatureState();
  globalThis.portalBulkUsers?.reset();
  currentRole = null;
  cancelClientProfileDownload();
  clientProfileDownloadButton.disabled = true;
  if (inventoryTimer) {
    clearInterval(inventoryTimer);
    inventoryTimer = null;
  }
  try {
    const response = await fetch("/api/session", {
      method: "DELETE",
      headers: { "x-csrf-token": csrfToken || "" },
    });
    if (!response.ok) throw new Error("session_unavailable");
    if (inventoryTimer) {
      clearInterval(inventoryTimer);
      inventoryTimer = null;
    }
    portalCard.hidden = true;
    routerSummary.hidden = true;
    authCard.hidden = false;
    await initializePortal();
  } catch {
    await initializePortal();
    noticeCopy.textContent = "Sign out could not be completed. Try again.";
  } finally {
    signoutButton.disabled = false;
  }
});

addUserButton.addEventListener("click", () => {
  if (!canManageUsers() || createUserPending) return;
  userForm.hidden = false;
  addUserButton.hidden = true;
  setUsersStatus("New client credentials will be created on RouterOS and stored securely here.");
  userForm.elements.username.focus();
});

cancelUserButton.addEventListener("click", () => {
  resetCreateUserForm();
  addUserButton.hidden = !canManageUsers() || activeView !== "users";
});

userForm.addEventListener("submit", async (event) => {
  event.preventDefault();
  if (!canManageUsers() || createUserPending || !userForm.reportValidity()) return;
  const generation = portalGeneration, requestId = ++createUserRequestId, role = currentRole;
  const current = () => canManageUsers() && currentRole === role && generation === portalGeneration && requestId === createUserRequestId;
  createUserPending = true;
  setFormEnabled(userForm, false);
  setUsersStatus("Creating the VPN user and verifying RouterOS…");
  try {
    const response = await fetch("/api/vpn-users", {
      method: "POST",
      headers: {
        "content-type": "application/json",
        "x-csrf-token": csrfToken || "",
      },
      body: JSON.stringify({
        username: userForm.elements.username.value,
        email: userForm.elements.email.value,
        password: userForm.elements.password.value,
        password_confirmation: userForm.elements.password_confirmation.value,
      }),
    });
    if (!current()) return;
    if (response.status === 401) { await initializePortal(); return; }
    const body = await responseJson(response);
    if (!current()) return;
    if (!response.ok) throw new Error(body.error || "vpn_user_unavailable");
    userForm.reset();
    userForm.hidden = true;
    addUserButton.hidden = activeView !== "users";
    setUsersStatus("VPN user created and verified.", "success");
    await refreshInventory();
  } catch (error) {
    if (!current()) return;
    const code = error instanceof Error ? error.message : "";
    setUsersStatus(messages[code] || "The VPN user could not be created. Try again.", "error");
    if (code === "csrf_token_invalid") await initializePortal();
  } finally {
    if (current()) { createUserPending = false; setFormEnabled(userForm, true); }
  }
});

function resetVpnUserEditor() {
  globalThis.portalGroups?.resetEditor();
  editorAccountId = null;
  editorIdentityVerified = true;
  editorSerial++;
  profileEditingUsername = null;
  passwordEditingUsername = null;
  editorEnabled = null;
  delete userProfileDialog.dataset.busy;
  userProfileForm.reset();
  userPasswordForm.reset();
  userExpiryForm.reset();
  disconnectOnSuspend.checked = false;
  disconnectOnPassword.checked = false;
  userPasswordForm.hidden = true;
  userProfileStatus.textContent = "";
  userProfileStatus.dataset.state = "info";
  userPasswordStatus.textContent = "";
  userPasswordStatus.dataset.state = "info";
  userProfileDialogCopy.textContent = "";
  editUserPasswordButton.setAttribute("aria-expanded", "false");
  setVpnUserEditorBusy(false);
}

function setVpnUserEditorBusy(busy) {
  globalThis.portalGroups?.editorBusy(busy);
  if (busy) userProfileDialog.dataset.busy = "true";
  else delete userProfileDialog.dataset.busy;
  const actionsBlocked = busy || !editorIdentityVerified;
  setFormEnabled(userProfileForm, !actionsBlocked);
  setFormEnabled(userPasswordForm, !actionsBlocked);
  setFormEnabled(userExpiryForm, !actionsBlocked);
  disconnectOnSuspend.disabled = actionsBlocked;
  for (const button of [editUserPasswordButton, toggleUserStateButton, disconnectUserButton, deleteEditorUserButton]) button.disabled = actionsBlocked;
  closeUserEditorButton.disabled = busy;
  const profilesAvailable = userProfileForm.dataset.profilesAvailable === "true";
  userProfileSelect.disabled = actionsBlocked || !profilesAvailable;
  saveUserProfileButton.disabled = actionsBlocked || !profilesAvailable;
  toggleUserStateButton.disabled = actionsBlocked || typeof editorEnabled !== "boolean";
  toggleUserStateButton.textContent = editorEnabled === false ? "Activate" : "Suspend";
  toggleUserStateButton.title = typeof editorEnabled === "boolean" ? "" : "Refresh the user list to verify the current state.";
}

function confirmVpnUserEditorIdentity(username, accountId) {
  if (!canManageUsers() || !userProfileDialog.open || profileEditingUsername !== username || typeof accountId !== "string" || !accountId || (editorAccountId && editorAccountId !== accountId)) return;
  editorAccountId = accountId;
  editorIdentityVerified = true;
  setVpnUserEditorBusy(!!userProfileDialog.dataset.busy);
}

function openVpnUserProfileEditor(username, currentProfile, profiles, enabled, expiresAt = null, expectedAccountId = null) {
  if (!canManageUsers() || userProfileDialog.dataset.busy) return;
  resetVpnUserEditor();
  profileEditingUsername = username;
  editorAccountId = expectedAccountId;
  editorIdentityVerified = !expectedAccountId;
  if (Number.isSafeInteger(expiresAt)) {
    const date = new Date(expiresAt * 1000);
    userExpiryInput.value = new Date(date.getTime() - date.getTimezoneOffset() * 60000).toISOString().slice(0, 16);
  } else userExpiryInput.value = "";
  editorEnabled = typeof enabled === "boolean" ? enabled : null;
  userProfileDialogCopy.textContent = username + " · " + (editorEnabled === true ? "Enabled" : editorEnabled === false ? "Suspended" : "State unavailable");
  const available = Array.isArray(profiles) && profiles.length > 0;
  userProfileForm.dataset.profilesAvailable = String(available);
  userProfileSelect.replaceChildren();
  for (const profile of available ? profiles : [currentProfile || "Profiles unavailable"]) {
    const option = document.createElement("option");
    option.value = profile;
    option.textContent = globalThis.portalPolicies?.label?.(profile) || profile;
    userProfileSelect.append(option);
  }
  if (available && profiles.includes(currentProfile)) userProfileSelect.value = currentProfile;
  if (!available) userProfileStatus.textContent = "RouterOS profiles are unavailable. Other user actions remain available.";
  setVpnUserEditorBusy(false);
  userProfileDialog.showModal();
  void globalThis.portalGroups?.openEditor(username, expectedAccountId);
  closeUserEditorButton.focus();
}

async function runVpnUserEditorAction(username, method, suffix, payload, message, options = {}) {
  const generation = portalGeneration;
  const serial = editorSerial;
  const isCurrentOwner = () => canManageUsers() && generation === portalGeneration
    && serial === editorSerial && profileEditingUsername === username;
  if (!isCurrentOwner() || !editorIdentityVerified || userProfileDialog.dataset.busy) return;
  const status = options.password ? userPasswordStatus : userProfileStatus;
  setVpnUserEditorBusy(true);
  status.textContent = "Saving and verifying RouterOS…";
  status.dataset.state = "info";
  try {
    const headers = { "x-csrf-token": csrfToken || "" };
    if (editorAccountId) headers["x-vpn-account-id"] = editorAccountId;
    if (payload) headers["content-type"] = "application/json";
    const response = await fetch("/api/vpn-users/" + encodeURIComponent(username) + suffix, {
      method, headers, ...(payload ? { body: JSON.stringify(payload) } : {}),
    });
    const body = await responseJson(response);
    if (!isCurrentOwner()) return;
    if (!response.ok) throw new Error(body.error || "vpn_user_unavailable");
    status.textContent = message;
    status.dataset.state = "success";
    setUsersStatus(username + ": " + message, "success");
    if (typeof options.enabled === "boolean") {
      editorEnabled = options.enabled;
      userProfileDialogCopy.textContent = username + " · " + (editorEnabled ? "Enabled" : "Suspended");
    }
    await refreshInventory();
    if (!isCurrentOwner()) return;
    if (options.deleted) {
      if (openDevicesUsername === username.toLowerCase()) openDevicesUsername = null;
      userProfileDialog.close();
      resetVpnUserEditor();
    }
  } catch (error) {
    if (!isCurrentOwner()) return;
    const code = error instanceof Error ? error.message : "";
    status.textContent = messages[code] || "The change could not be verified. Refresh the user list and review RouterOS.";
    status.dataset.state = "error";
    if (code === "vpn_user_disconnect_unverified" && suffix === "/state" && payload?.enabled === false) {
      editorEnabled = false;
      userProfileDialogCopy.textContent = username + " · Suspended";
      status.textContent = "The user was suspended, but disconnecting active sessions could not be verified. Use Disconnect sessions to retry.";
    }
    if (code === "vpn_user_password_updated_disconnect_unverified" || code === "vpn_user_disconnect_unverified") {
      await refreshInventory();
    }
    if (code === "csrf_token_invalid") await initializePortal();
  } finally {
    if (isCurrentOwner()) {
      if (options.password) userPasswordForm.reset();
      setVpnUserEditorBusy(false);
    }
  }
}

async function deleteVpnUser(username) {
  if (!canManageUsers() || profileEditingUsername !== username || userProfileDialog.dataset.busy) return;
  if (!window.confirm("Delete VPN user \"" + username + "\"? Their portal sign-in will be revoked.")) return;
  await runVpnUserEditorAction(username, "DELETE", "", null, "Deleted and verified absent.", { deleted: true });
}

async function setVpnUserEnabled(username, enabled) {
  if (!canManageUsers() || profileEditingUsername !== username || userProfileDialog.dataset.busy) return;
  if (!window.confirm((enabled ? "Activate" : "Suspend") + " VPN user \"" + username + "\"?")) return;
  const disconnect = !enabled && disconnectOnSuspend.checked;
  await runVpnUserEditorAction(username, "PATCH", "/state", { enabled, disconnect_sessions: disconnect },
    enabled ? "Activated." : disconnect ? "Suspended and disconnected." : "Suspended. Existing sessions were not requested to disconnect.", { enabled });
}

closeUserEditorButton.addEventListener("click", () => {
  if (userProfileDialog.dataset.busy) return;
  userProfileDialog.close();
  resetVpnUserEditor();
});
editUserPasswordButton.addEventListener("click", () => changeVpnUserPassword(profileEditingUsername));
toggleUserStateButton.addEventListener("click", () => {
  if (typeof editorEnabled === "boolean") void setVpnUserEnabled(profileEditingUsername, !editorEnabled);
});
deleteEditorUserButton.addEventListener("click", () => void deleteVpnUser(profileEditingUsername));

userProfileForm.addEventListener("submit", async (event) => {
  event.preventDefault();
  if (!canManageUsers() || !profileEditingUsername || userProfileDialog.dataset.busy
    || userProfileForm.dataset.profilesAvailable !== "true" || !userProfileForm.reportValidity()) return;
  await runVpnUserEditorAction(profileEditingUsername, "PATCH", "", { profile: userProfileSelect.value }, "Profile updated. Password unchanged.");
});

async function changeVpnUserPassword(username) {
  if (!canManageUsers() || !username || profileEditingUsername !== username || userProfileDialog.dataset.busy) return;
  passwordEditingUsername = username;
  userPasswordForm.reset();
  userPasswordForm.hidden = false;
  editUserPasswordButton.setAttribute("aria-expanded", "true");
  userPasswordDialogCopy.textContent = "Use 12–127 printable ASCII characters. The next profile download includes the new password. It will not be shown after saving.";
  userPasswordStatus.textContent = "";
  userPasswordForm.elements.password.focus();
}

document.querySelector("#cancel-user-password").addEventListener("click", () => {
  if (userProfileDialog.dataset.busy) return;
  userPasswordForm.reset();
  userPasswordForm.hidden = true;
  userPasswordStatus.textContent = "";
  passwordEditingUsername = null;
  editUserPasswordButton.setAttribute("aria-expanded", "false");
});

userPasswordForm.addEventListener("submit", async (event) => {
  event.preventDefault();
  if (!canManageUsers() || !passwordEditingUsername || passwordEditingUsername !== profileEditingUsername
    || userProfileDialog.dataset.busy || !userPasswordForm.reportValidity()) return;
  const password = userPasswordForm.elements.password.value;
  const confirmation = userPasswordForm.elements.password_confirmation.value;
  if (!/^[\x20-\x7e]{12,127}$/u.test(password) || password.includes("</auth-user-pass>")) {
    userPasswordStatus.textContent = "Use 12–127 printable ASCII characters without </auth-user-pass>.";
    userPasswordStatus.dataset.state = "error";
    return;
  }
  if (password !== confirmation) {
    userPasswordStatus.textContent = messages.passwords_do_not_match;
    userPasswordStatus.dataset.state = "error";
    return;
  }
  await runVpnUserEditorAction(passwordEditingUsername, "PUT", "/password", { password, password_confirmation: confirmation, disconnect_sessions: disconnectOnPassword.checked },
    "Password updated. The next Download profile uses the new password.", { password: true });
});

async function loadHistory(reset) {
  const generation = portalGeneration;
  const isCurrentOwner = () => isAdminRole() && generation === portalGeneration;
  if (!isCurrentOwner()) return;
  const requestId = ++historyRequestId;
  const filterKey = JSON.stringify([historyAction.value, historyOutcome.value, historyUsername.value.trim(), historyFrom.value, historyUntil.value]);
  if (filterKey !== historyFilterKey) reset = true;
  historyFilterKey = filterKey;
  if (reset) historyCursor = null;
  historyFilters.hidden = false;
  historyList.hidden = false;
  if (reset) {
    historyList.replaceChildren();
    const loading = document.createElement("li");
    loading.textContent = "Loading history…";
    historyList.append(loading);
  }
  historyStatus.textContent = reset ? "Loading history…" : "Loading older events…";
  historyStatus.dataset.state = "info";
  historyButton.disabled = true;
  loadMoreHistoryButton.disabled = true;
  try {
    const query = new URLSearchParams({ limit: "50" });
    if (historyAction.value) query.set("action", historyAction.value);
    if (historyOutcome.value) query.set("outcome", historyOutcome.value);
    if (historyUsername.value.trim()) query.set("username", historyUsername.value.trim());
    if (historyFrom.value) query.set("from", historyFrom.value);
    if (historyUntil.value) query.set("until", historyUntil.value);
    if (!reset && historyCursor !== null) query.set("before", String(historyCursor));
    const response = await fetch("/api/audit-history?" + query.toString(), { cache: "no-store" });
    if (!isCurrentOwner() || requestId !== historyRequestId) return;
    if (response.status === 401) { await initializePortal(); return; }
    const body = await responseJson(response);
    if (!isCurrentOwner() || requestId !== historyRequestId) return;
    if (!response.ok || !Array.isArray(body.events)) throw new Error("audit_history_unavailable");
    if (reset) historyList.replaceChildren();
    for (const event of body.events) {
      const item = document.createElement("li");
      item.textContent = [event.created_at, event.actor_role, event.actor, event.action, event.target, event.outcome, event.metadata].filter(Boolean).join(" · ");
      historyList.append(item);
    }
    if (reset && !body.events.length) {
      const empty = document.createElement("li");
      empty.textContent = "No history matches these filters.";
      historyList.append(empty);
    }
    historyCursor = body.next_before ?? null;
    historyHasMore = historyCursor !== null;
    historyStatus.dataset.state = "info";
    historyButton.textContent = "Refresh history";
    loadMoreHistoryButton.hidden = !historyHasMore;
    historyStatus.textContent = body.events.length
      ? "Showing " + historyList.children.length + " event(s)."
      : "No more history.";
  } catch {
    if (!isCurrentOwner() || requestId !== historyRequestId) return;
    historyList.replaceChildren();
    const error = document.createElement("li");
    error.textContent = "History is unavailable. Try again shortly.";
    historyList.append(error);
    historyStatus.textContent = "History could not be loaded.";
    historyStatus.dataset.state = "error";
    loadMoreHistoryButton.hidden = true;
  } finally {
    if (isCurrentOwner() && requestId === historyRequestId) {
      historyButton.disabled = false;
      loadMoreHistoryButton.disabled = false;
    }
  }
}

userProfileDialog.addEventListener("cancel", (event) => {
  if (userProfileDialog.dataset.busy) event.preventDefault();
  else resetVpnUserEditor();
});
userProfileDialog.addEventListener("close", () => {
  if (!userProfileDialog.open) resetVpnUserEditor();
});

historyButton.addEventListener("click", () => void loadHistory(true));
historyFilters.addEventListener("submit", (event) => {
  event.preventDefault();
  void loadHistory(true);
});
loadMoreHistoryButton.addEventListener("click", () => void loadHistory(false));


// Persistent usage is kept separate from live tunnel-counter rendering.
function formatUsageBytes(value) {
  const bytes = parseSessionCounter(value);
  if (bytes === null) return "Unavailable";
  const divisor = bytes >= 1000000000000n ? 1000000000000n : 1000000000n;
  const scaled = (bytes * 100n + divisor / 2n) / divisor;
  return String(scaled / 100n) + "." + String(scaled % 100n).padStart(2, "0")
    + (divisor === 1000000000000n ? " TB" : " GB");
}

function renderUsageHistory(body) {
  const users = Array.isArray(body.users) ? body.users : [];
  const daily = Array.isArray(body.daily) ? body.daily : [];
  usageUsers.replaceChildren();
  usageDaily.replaceChildren();
  usageChart.replaceChildren();
  const addRow = (target, values) => {
    const row = document.createElement("tr");
    for (const value of values) {
      const cell = document.createElement("td");
      cell.textContent = String(value);
      row.append(cell);
    }
    target.append(row);
  };
  for (const user of users) addRow(usageUsers, [user.username, formatUsageBytes(user.upload_bytes), formatUsageBytes(user.download_bytes)]);
  if (!users.length) addRow(usageUsers, ["No recorded usage in this period.", "—", "—"]);
  const byDay = new Map();
  for (const point of daily) {
    addRow(usageDaily, [point.day, point.username, formatUsageBytes(point.upload_bytes), formatUsageBytes(point.download_bytes)]);
    const upload = parseSessionCounter(point.upload_bytes);
    const download = parseSessionCounter(point.download_bytes);
    if (!/^\d{4}-\d{2}-\d{2}$/u.test(point.day) || upload === null || download === null) continue;
    const value = byDay.get(point.day) || { upload: 0n, download: 0n };
    value.upload += upload;
    value.download += download;
    byDay.set(point.day, value);
  }
  if (!daily.length) addRow(usageDaily, ["No daily measurements yet.", "—", "—", "—"]);
  const points = [...byDay].sort(([a], [b]) => a.localeCompare(b));
  let maximum = 1n;
  for (const [, value] of points) maximum = [maximum, value.upload, value.download].reduce((a, b) => a > b ? a : b);
  if (points.length) {
    const svg = document.createElementNS("http://www.w3.org/2000/svg", "svg");
    svg.setAttribute("viewBox", "0 0 900 190");
    svg.setAttribute("aria-hidden", "true");
    const width = 900 / points.length;
    for (const [index, [day, value]] of points.entries()) {
      for (const [offset, kind] of [[0, "upload"], [0.5, "download"]]) {
        const height = Number(value[kind] * 15000n / maximum) / 100;
        const bar = document.createElementNS("http://www.w3.org/2000/svg", "rect");
        bar.setAttribute("x", String(index * width + offset * width));
        bar.setAttribute("y", String(160 - height));
        bar.setAttribute("width", String(Math.max(1, width * 0.42)));
        bar.setAttribute("height", String(height));
        bar.setAttribute("class", "usage-bar-" + kind);
        const title = document.createElementNS("http://www.w3.org/2000/svg", "title");
        title.textContent = day + " · " + kind + " " + formatUsageBytes(String(value[kind]));
        bar.append(title);
        svg.append(bar);
      }
      if (index === 0 || index === points.length - 1 || index % Math.ceil(points.length / 6) === 0) {
        const label = document.createElementNS("http://www.w3.org/2000/svg", "text");
        label.setAttribute("x", String(index * width));
        label.setAttribute("y", "182");
        label.setAttribute("text-anchor", index === points.length - 1 ? "end" : "start");
        label.textContent = day.slice(5);
        svg.append(label);
      }
    }
    usageChart.append(svg);
  }
  usageChart.setAttribute("aria-label", points.length ? "Daily uploaded and downloaded traffic; exact values are in the Daily traffic values table." : "No measured traffic yet.");
  usageCoverage.textContent = body.coverage_note || "Sampled traffic only. Collection gaps and traffic between samples cannot be recovered.";
  const last = Number.isSafeInteger(body.last_sample_at) ? new Date(body.last_sample_at * 1000).toLocaleString() : "not sampled yet";
  usageStatus.textContent = "Recorded usage · Last sample " + last + ". Measurements are collected about every " + (body.sampling_interval_seconds || 30) + " seconds.";
  usageStatus.dataset.state = "info";
}

async function loadUsage() {
  const generation = portalGeneration;
  const requestId = ++usageRequestId;
  const isCurrentOwner = () => isAdminRole() && generation === portalGeneration && requestId === usageRequestId;
  if (!isCurrentOwner()) return;
  const username = usageUser.value;
  const query = new URLSearchParams(usageDays.value === "month" ? { period: "month" } : { days: usageDays.value || "30" });
  if (username) query.set("username", username);
  usageStatus.textContent = "Loading recorded traffic…";
  usageStatus.dataset.state = "info";
  loadUsageButton.disabled = true;
  try {
    const response = await fetch("/api/usage?" + query.toString(), { cache: "no-store" });
    if (!isCurrentOwner()) return;
    if (response.status === 401) { await initializePortal(); return; }
    const body = await responseJson(response);
    if (!isCurrentOwner()) return;
    if (!response.ok || !Array.isArray(body.users) || !Array.isArray(body.daily)) throw new Error("usage_unavailable");
    if (!username) {
      usageUser.replaceChildren();
      const all = document.createElement("option");
      all.value = "";
      all.textContent = "All users";
      usageUser.append(all);
      for (const name of [...new Set(body.users.map(user => user.username))].sort()) {
        const option = document.createElement("option");
        option.value = name;
        option.textContent = name;
        usageUser.append(option);
      }
    }
    renderUsageHistory(body);
  } catch {
    if (!isCurrentOwner()) return;
    usageUsers.replaceChildren();
    usageDaily.replaceChildren();
    usageChart.replaceChildren();
    usageCoverage.textContent = "";
    usageStatus.textContent = "Recorded traffic could not be loaded. Try again shortly.";
    usageStatus.dataset.state = "error";
  } finally {
    if (isCurrentOwner()) loadUsageButton.disabled = false;
  }
}

async function exportHistory() {
  const generation = portalGeneration;
  const requestId = ++exportRequestId;
  const isCurrentOwner = () => isAdminRole() && generation === portalGeneration && requestId === exportRequestId;
  if (!isCurrentOwner()) return;
  const query = new URLSearchParams();
  if (historyAction.value) query.set("action", historyAction.value);
  if (historyOutcome.value) query.set("outcome", historyOutcome.value);
  if (historyUsername.value.trim()) query.set("username", historyUsername.value.trim());
  if (historyFrom.value) query.set("from", historyFrom.value);
  if (historyUntil.value) query.set("until", historyUntil.value);
  exportHistoryButton.disabled = true;
  historyStatus.textContent = "Preparing filtered CSV…";
  try {
    const response = await fetch("/api/audit-history/export.csv?" + query.toString(), { cache: "no-store" });
    if (!isCurrentOwner()) return;
    if (response.status === 401) { await initializePortal(); return; }
    if (!response.ok) throw new Error("audit_export_unavailable");
    const blob = await response.blob();
    if (!isCurrentOwner()) return;
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = "vpn-portal-history.csv";
    link.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
    historyStatus.dataset.state = "info";
    historyStatus.textContent = "CSV downloaded with the selected filters (up to 10,000 retained events).";
  } catch {
    if (!isCurrentOwner()) return;
    historyStatus.dataset.state = "error";
    historyStatus.textContent = "CSV export failed. Check the date range and try again.";
  } finally {
    if (isCurrentOwner()) exportHistoryButton.disabled = false;
  }
}

usageFilters.addEventListener("submit", event => { event.preventDefault(); void loadUsage(); });
exportHistoryButton.addEventListener("click", () => void exportHistory());
disconnectUserButton.addEventListener("click", async () => {
  const username = profileEditingUsername;
  if (!canManageUsers() || !username || userProfileDialog.dataset.busy) return;
  if (!window.confirm("Disconnect all active VPN sessions for \"" + username + "\"? The account’s enabled state will not change. Enabled, unexpired clients may reconnect.")) return;
  await runVpnUserEditorAction(username, "POST", "/disconnect", null, "Active sessions disconnected and verified.");
});
userExpiryForm.addEventListener("submit", async event => {
  event.preventDefault();
  if (!canManageUsers() || !profileEditingUsername || userProfileDialog.dataset.busy || !userExpiryForm.reportValidity()) return;
  const expiresAt = userExpiryInput.value ? Math.floor(new Date(userExpiryInput.value).getTime() / 1000) : null;
  if (expiresAt !== null && (!Number.isSafeInteger(expiresAt) || expiresAt <= Date.now() / 1000)) {
    userProfileStatus.textContent = "Choose an expiry time in the future, or clear the field for no expiry.";
    userProfileStatus.dataset.state = "error";
    return;
  }
  await runVpnUserEditorAction(profileEditingUsername, "PATCH", "/expiry", { expires_at: expiresAt }, expiresAt === null ? "Expiry removed. Account activation is unchanged." : "Account expiry saved.");
});

initializePortal();
