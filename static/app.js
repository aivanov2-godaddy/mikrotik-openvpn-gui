const signInForm = document.querySelector("#signin-form");
const setupForm = document.querySelector("#setup-form");
const statusMessage = document.querySelector("#setup-status");
const authCard = document.querySelector("#auth-card");
const portalCard = document.querySelector("#portal-card");
const accountLabel = document.querySelector("#account-label");
const noticeTitle = document.querySelector("#notice-title");
const noticeCopy = document.querySelector("#notice-copy");
const signoutButton = document.querySelector("#signout-button");
const routerSummary = document.querySelector("#router-summary");
const routerModel = document.querySelector("#router-model");
const routerVersion = document.querySelector("#router-version");
const routerUptime = document.querySelector("#router-uptime");
const serverList = document.querySelector("#server-list");
const serverReadiness = document.querySelector("#server-readiness");
const userList = document.querySelector("#user-list");
const sessionCount = document.querySelector("#session-count");
const sidebar = document.querySelector("#sidebar");
const workspaceTabs = document.querySelector("#workspace-tabs");
const contentToolbar = document.querySelector("#content-toolbar");
const portalTitle = document.querySelector("#portal-title");
const viewTitle = document.querySelector("#view-title");
const toolbarHint = document.querySelector("#toolbar-hint");
const sidebarStatus = document.querySelector("#sidebar-status");
const sidebarStatusLabel = document.querySelector("#sidebar-status-label");
const userCount = document.querySelector("#user-count");
const portalNotice = document.querySelector("#portal-notice");
const clientDevicePanel = document.querySelector("#client-device-panel");
const clientDevicesStatus = document.querySelector("#client-devices-status");
const clientDeviceList = document.querySelector("#client-device-list");
const routerLed = document.querySelector(".router-led");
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
let ovpnServerReady = false;

const messages = {
  credentials_invalid: "Email, username, or password is incorrect.",
  too_many_attempts: "Too many sign-in attempts. Try again in 15 minutes.",
  csrf_token_invalid: "This form expired. Please try again.",
  password_length_invalid: "Use a password between 12 and 1024 characters.",
  passwords_do_not_match: "The passwords do not match.",
  setup_token_invalid: "The setup token is incorrect.",
  owner_already_exists: "The owner account is already set up. Sign in instead.",
  setup_unavailable: "Owner setup is unavailable. Ask the network owner for help.",
  setup_status_unavailable: "Portal setup could not be checked. Try again shortly.",
  session_unavailable: "Sign-in is temporarily unavailable. Try again shortly.",
  sign_in_unavailable: "Sign-in is temporarily unavailable. Try again shortly.",
  vpn_user_exists: "That username or email is already in use.",
  vpn_username_invalid: "Use 1–64 letters, numbers, dots, underscores, or hyphens for the username.",
  vpn_email_invalid: "Enter a valid email address.",
  vpn_user_not_found: "That VPN user no longer exists.",
  vpn_user_devices_active: "Revoke this user's devices before deleting the VPN account.",
  vpn_user_routeros_mismatch: "RouterOS user state changed. No account was deleted; refresh and review it.",
  vpn_user_delete_unverified: "RouterOS could not verify the deletion. The user remains unavailable until state is checked.",
  vpn_user_partial_state: "The RouterOS change needs owner review before this account can be used.",
  vpn_user_operation_in_progress: "Another operation is already changing this user. Try again shortly.",
  ovpn_server_not_ready: "No enabled OpenVPN server requires a client certificate. No VPN user was created.",
  routeros_readback_failed: "RouterOS did not confirm the new user. The portal did not report success.",
  vpn_user_unavailable: "The VPN user could not be saved. Try again after checking the router.",
  routeros_unavailable: "RouterOS is unavailable. No verified change was made.",
};

function setFormEnabled(form, enabled) {
  for (const control of form.querySelectorAll("input, button")) {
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

function setActiveView(view) {
  if (currentRole !== "owner" || !["overview", "users"].includes(view)) return;
  activeView = view;
  for (const panel of viewPanels) panel.hidden = panel.dataset.viewPanel !== view;
  for (const button of viewButtons) {
    const active = button.dataset.view === view;
    button.classList.toggle("is-active", active);
    if (active) button.setAttribute("aria-current", "page");
    else button.removeAttribute("aria-current");
  }
  const isUsers = view === "users";
  viewTitle.textContent = isUsers ? "VPN users" : "Overview";
  toolbarHint.textContent = isUsers ? "Live RouterOS list" : "Router summary";
  addUserButton.hidden = !isUsers;
  addUserButton.disabled = isUsers && !ovpnServerReady;
}

function setServerReadiness(ready, label, state, message) {
  ovpnServerReady = ready;
  addUserButton.disabled = currentRole === "owner" && activeView === "users" && !ready;
  addUserButton.title = ready ? "" : message;
  serverReadiness.textContent = label;
  serverReadiness.dataset.state = state;
  if (!ready && currentRole === "owner") {
    if (!userForm.hidden) {
      userForm.reset();
      userForm.hidden = true;
      addUserButton.hidden = false;
      setFormEnabled(userForm, true);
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

function setRouterState(state, label) {
  sidebarStatus.dataset.state = state;
  sidebarStatusLabel.textContent = label;
  routerLed.dataset.state = state;
}

function setFooterStatus(state, message) {
  footerStatus.dataset.state = state;
  footerStatusCopy.textContent = message;
}

async function initializePortal() {
  csrfToken = null;
  currentRole = null;
  document.body.classList.remove("owner-mode");
  signInForm.hidden = true;
  setupForm.hidden = true;
  authCard.hidden = false;
  portalCard.hidden = true;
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
      return;
    }

    const sessionResponse = await fetch("/api/session", { cache: "no-store" });
    if (!sessionResponse.ok) throw new Error("session_unavailable");
    const session = await responseJson(sessionResponse);
    csrfToken = session.csrf_token;
    if (session.authenticated) {
      showPortal(session);
      if (session.role === "owner") {
        await refreshInventory();
        inventoryTimer = setInterval(refreshInventory, 15000);
      } else if (session.role === "client") {
        await Promise.all([refreshClientStatus(), refreshClientDevices()]);
        inventoryTimer = setInterval(() => {
          refreshClientStatus();
          refreshClientDevices();
        }, 15000);
      }
      return;
    }

    authCard.hidden = false;
    portalCard.hidden = true;
    signInForm.hidden = false;
    setFormEnabled(signInForm, true);
    setStatus("Sign in with your owner or client account.");
  } catch (error) {
    const code = error instanceof Error ? error.message : "";
    setStatus(messages[code] || "Portal is unavailable. Try again shortly.", "error");
  }
}

function showPortal(session) {
  authCard.hidden = true;
  portalCard.hidden = false;
  const isOwner = session.role === "owner";
  currentRole = isOwner ? "owner" : "client";
  document.body.classList.toggle("owner-mode", isOwner);
  sidebar.hidden = !isOwner;
  workspaceTabs.hidden = !isOwner;
  contentToolbar.hidden = !isOwner;
  signoutButton.hidden = false;
  routerSummary.hidden = true;
  clientDevicePanel.hidden = isOwner;
  portalTitle.textContent = isOwner ? "Router management" : "Your VPN connection";
  accountLabel.textContent = isOwner ? "Signed in as the owner" : "Signed in as " + (session.user_id || "VPN client");
  if (isOwner) setActiveView("overview");
  noticeTitle.textContent = isOwner ? "Checking RouterOS connection…" : "Checking VPN connection…";
  portalNotice.dataset.state = "unknown";
  noticeCopy.textContent = isOwner
    ? "Reading router status securely."
    : "Checking your OpenVPN connection status.";
  setFooterStatus("unknown", isOwner ? "Router status checking" : "VPN status checking");
}

async function refreshClientStatus() {
  try {
    const response = await fetch("/api/me/vpn-status", { cache: "no-store" });
    if (response.status === 401) {
      await initializePortal();
      return;
    }
    if (!response.ok) throw new Error("routeros_unavailable");
    const status = await responseJson(response);
    if (status.connected) {
      noticeTitle.textContent = "VPN connected";
      portalNotice.dataset.state = "ready";
      noticeCopy.textContent = status.uptime
        ? "Connected for " + status.uptime + ". Checked just now."
        : "Your OpenVPN connection is active. Checked just now.";
      setFooterStatus("ready", status.uptime ? "VPN connected · " + status.uptime : "VPN connected");
    } else {
      noticeTitle.textContent = "VPN not connected";
      portalNotice.dataset.state = "ready";
      noticeCopy.textContent = "No active OpenVPN connection for this account. Checked just now.";
      setFooterStatus("ready", "VPN not connected · checked just now");
    }
  } catch {
    noticeTitle.textContent = "VPN status unavailable";
    portalNotice.dataset.state = "error";
    noticeCopy.textContent = "Your connection could not be verified. Try again shortly.";
    setFooterStatus("error", "VPN status unavailable · unverified");
  }
}

async function refreshClientDevices() {
  try {
    const response = await fetch("/api/me/devices", { cache: "no-store" });
    if (response.status === 401) return;
    if (!response.ok) throw new Error("device_list_unavailable");
    const result = await responseJson(response);
    const devices = Array.isArray(result.devices) ? result.devices : [];
    clientDeviceList.replaceChildren();
    if (devices.length === 0) {
      const row = document.createElement("tr");
      const cell = document.createElement("td");
      cell.colSpan = 3;
      cell.textContent = "No device profiles have been issued.";
      row.append(cell);
      clientDeviceList.append(row);
      clientDevicesStatus.textContent = "No devices yet.";
    } else {
      for (const device of devices) {
        const row = document.createElement("tr");
        const name = document.createElement("td");
        const status = document.createElement("td");
        const added = document.createElement("td");
        name.textContent = device.device_name || "VPN device";
        status.textContent = device.status || "Unknown";
        const createdAt = typeof device.created_at === "string" ? device.created_at : "";
        const parsedDate = new Date(createdAt.replace(" ", "T") + "Z");
        added.textContent = createdAt && !Number.isNaN(parsedDate.getTime())
          ? parsedDate.toLocaleDateString()
          : createdAt || "—";
        row.append(name, status, added);
        clientDeviceList.append(row);
      }
      clientDevicesStatus.textContent = devices.length === 1
        ? "1 registered device."
        : devices.length + " registered devices.";
    }
    clientDevicesStatus.dataset.state = "ready";
  } catch {
    clientDeviceList.replaceChildren();
    clientDevicesStatus.textContent = "Device list unavailable. Try again shortly.";
    clientDevicesStatus.dataset.state = "error";
  }
}

async function refreshInventory() {
  try {
    const response = await fetch("/api/routeros/inventory", { cache: "no-store" });
    if (response.status === 401) {
      await initializePortal();
      return;
    }
    if (!response.ok) throw new Error("routeros_unavailable");
    const inventory = await responseJson(response);
    const router = inventory.router || {};
    routerModel.textContent = router.model || "MikroTik router";
    routerVersion.textContent = router.version || "Unknown";
    routerUptime.textContent = router.uptime || "Unknown";
    serverList.replaceChildren();
    const servers = Array.isArray(inventory.ovpn_servers) ? inventory.ovpn_servers : [];
    const enabledServers = servers.filter(server => server.enabled === true);
    const hasUnknownServerState = servers.some(server => server.enabled !== true && server.enabled !== false);
    const selectedServer = enabledServers.length === 1 ? enabledServers[0] : null;
    const readyServer = !hasUnknownServerState
      && selectedServer !== null
      && typeof selectedServer.name === "string"
      && selectedServer.name.trim() !== ""
      && selectedServer.requires_client_certificate === true;
    const readinessLabel = servers.length === 0
      ? "Not configured"
      : hasUnknownServerState
        ? "Unknown"
        : enabledServers.length > 1
          ? "Multiple enabled"
          : enabledServers.length === 0
            ? "Disabled"
            : selectedServer.requires_client_certificate === false
              ? "Client cert off"
              : readyServer
                ? "Ready"
                : "Unknown";
    const readinessState = readyServer ? "ready" : hasUnknownServerState || readinessLabel === "Unknown" ? "unknown" : "blocked";
    const readinessMessage = servers.length === 0
      ? "No OpenVPN server is configured. Add user is unavailable until RouterOS has one enabled server that requires client certificates."
      : "Add user is unavailable until RouterOS confirms exactly one enabled OpenVPN server that requires client certificates.";
    setServerReadiness(readyServer, readinessLabel, readinessState, readinessMessage);
    if (servers.length === 0) {
      const item = document.createElement("li");
      item.textContent = "No OpenVPN server is configured.";
      serverList.append(item);
    } else {
      for (const server of servers) {
        const item = document.createElement("li");
        const state = server.enabled === true ? "Enabled" : server.enabled === false ? "Disabled" : "State unknown";
        const endpoint = [server.protocol, server.port].filter(Boolean).join(" · ");
        const certificatePolicy = server.requires_client_certificate === true
          ? "Client certificate required"
          : server.requires_client_certificate === false
            ? "Client certificate not required"
            : "Certificate policy unknown";
        item.textContent = [server.name || "OpenVPN", state, endpoint, certificatePolicy].filter(Boolean).join(" — ");
        serverList.append(item);
      }
    }
    const sessions = Array.isArray(inventory.active_sessions) ? inventory.active_sessions : [];
    const users = Array.isArray(inventory.vpn_users) ? inventory.vpn_users : [];
    userCount.textContent = String(users.length);
    userCount.hidden = false;
    userList.replaceChildren();
    if (users.length === 0) {
      const row = document.createElement("tr");
      const cell = document.createElement("td");
      cell.colSpan = 4;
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
        const status = document.createElement("td");
        const enabled = user.enabled === true ? "Enabled" : user.enabled === false ? "Disabled" : "Unknown";
        status.textContent = user.active ? "Connected · " + enabled : "Offline · " + enabled;
        const actions = document.createElement("td");
        if (user.managed_by_portal && user.username) {
          const remove = document.createElement("button");
          remove.className = "delete-button";
          remove.type = "button";
          remove.textContent = "Delete";
          remove.setAttribute("aria-label", "Delete VPN user " + user.username);
          remove.addEventListener("click", () => deleteVpnUser(user.username));
          actions.append(remove);
        } else {
          actions.textContent = "—";
        }
        row.append(username, profile, status, actions);
        userList.append(row);
      }
    }
    sessionCount.textContent = sessions.length === 1
      ? "1 active VPN connection"
      : sessions.length + " active VPN connections";
    noticeTitle.textContent = "RouterOS connection verified";
    portalNotice.dataset.state = "ready";
    setRouterState("ready", "RouterOS connected");
    noticeCopy.textContent = "Status checked just now.";
    const model = router.model || "MikroTik router";
    const version = router.version || "RouterOS version unknown";
    setFooterStatus("ready", model + " · " + version + " · status current");
    routerSummary.hidden = false;
  } catch {
    setServerReadiness(false, "Unknown", "unknown", "OpenVPN server readiness could not be verified.");
    routerSummary.hidden = true;
    noticeTitle.textContent = "RouterOS connection unavailable";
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
    if (body.role === "owner") {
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
  signoutButton.disabled = true;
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
    noticeCopy.textContent = "Sign out could not be completed. Try again.";
  } finally {
    signoutButton.disabled = false;
  }
});

addUserButton.addEventListener("click", () => {
  userForm.hidden = false;
  addUserButton.hidden = true;
  setUsersStatus("New client credentials will be created on RouterOS and stored securely here.");
  userForm.elements.username.focus();
});

cancelUserButton.addEventListener("click", () => {
  userForm.reset();
  userForm.hidden = true;
  addUserButton.hidden = false;
  setUsersStatus("");
});

userForm.addEventListener("submit", async (event) => {
  event.preventDefault();
  if (!userForm.reportValidity()) return;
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
    const body = await responseJson(response);
    if (!response.ok) throw new Error(body.error || "vpn_user_unavailable");
    userForm.reset();
    userForm.hidden = true;
    addUserButton.hidden = false;
    setUsersStatus("VPN user created and verified.", "success");
    await refreshInventory();
  } catch (error) {
    const code = error instanceof Error ? error.message : "";
    setUsersStatus(messages[code] || "The VPN user could not be created. Try again.", "error");
    setFormEnabled(userForm, true);
    if (code === "csrf_token_invalid") await initializePortal();
  }
});

async function deleteVpnUser(username) {
  if (!window.confirm("Delete VPN user \"" + username + "\"? Their portal sign-in will be revoked.")) return;
  setUsersStatus("Deleting " + username + " and verifying RouterOS…");
  try {
    const response = await fetch("/api/vpn-users/" + encodeURIComponent(username), {
      method: "DELETE",
      headers: { "x-csrf-token": csrfToken || "" },
    });
    const body = await responseJson(response);
    if (!response.ok) throw new Error(body.error || "vpn_user_unavailable");
    setUsersStatus(username + " was deleted and verified absent.", "success");
    await refreshInventory();
  } catch (error) {
    const code = error instanceof Error ? error.message : "";
    setUsersStatus(messages[code] || "The deletion could not be verified. Review the router state.", "error");
    if (code === "csrf_token_invalid") await initializePortal();
  }
}

initializePortal();
