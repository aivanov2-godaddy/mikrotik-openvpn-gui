/* Private administrative organization; account identities survive every review. */
(() => {
  "use strict";
  const $ = id => document.getElementById(id);
  const panel = $("groups-panel");
  if (!panel) return;
  const manager = $("group-manager-dialog"), editor = $("user-profile-dialog");
  const allowed = () => ["owner", "operator", "viewer"].includes(currentRole);
  const writable = () => ["owner", "operator"].includes(currentRole);
  let groups = [], rows = [], profiles = [], inventoryUsers = [], nextAfter = null;
  let epoch = 0, controller = null, loading = false, changeBusy = false, editGroup = null;
  let editEpoch = 0, editController = null, metadata = null, metadataBusy = false;
  const selected = new Map();
  const message = (id, text, error = false) => { $(id).textContent = text; $(id).dataset.state = error ? "error" : "info"; };
  const explain = code => ({
    user_group_exists: "A group already has that name.",
    user_organization_changed: "This account or group changed. Close and reopen Edit, or refresh groups, before saving again.",
    user_notes_invalid: "Keep notes within 2,000 characters, without control characters other than tabs and line breaks.",
    user_organization_invalid: "Check the selected group and refresh before retrying.",
    user_organization_filter_invalid: "Check your search and group filter, then retry.",
    vpn_user_not_found: "This managed account is no longer available.",
    user_group_name_invalid: "Use a group name of 1–64 characters without control characters.",
    user_group_name_exists: "A group already has that name.",
    user_group_conflict: "This group changed. Refresh before editing it again.",
    user_metadata_conflict: "This user's notes or group changed. Close and reopen Edit to load the latest version.",
    user_metadata_account_changed: "This account was replaced. Refresh and open the current user.",
    user_group_not_found: "This group no longer exists. Refresh and choose another.",
    user_metadata_not_found: "This managed account is no longer available.",
    user_metadata_invalid: "Check the group and keep notes within 2,000 characters.",
    user_group_limit: "Up to 100 groups are supported. Remove an unused group first.",
    authentication_required: "Your session ended. Sign in again.",
    forbidden: "Your account no longer has permission for this action."
  })[code] || "The change could not be completed. Refresh and try again.";
  async function api(path, method = "GET", body, signal) {
    const response = await fetch(path, { method, cache: "no-store", credentials: "same-origin", signal,
      headers: { ...(method !== "GET" ? { "x-csrf-token": csrfToken || "" } : {}), ...(body === undefined ? {} : { "Content-Type": "application/json" }) },
      ...(body === undefined ? {} : { body: JSON.stringify(body) }) });
    const data = response.status === 204 ? null : await response.json();
    if (!response.ok) throw new Error(data?.error || "groups_unavailable");
    return data;
  }
  const current = (generation, request) => allowed() && !panel.hidden && generation === portalGeneration && request === epoch;
  function selectionChanged() {
    $("groups-selection-copy").textContent = `${selected.size} selected. Select up to 25 users per reviewed batch; larger groups need separate batches.`;
    $("groups-policy-review").disabled = !writable() || selected.size === 0 || !$("groups-policy").value || loading;
  }
  function editorBusy(busy) {
    for (const element of $("user-organization-form").querySelectorAll("input,select,textarea,button")) element.disabled = busy || metadataBusy || !metadata || !writable();
  }
  function resetEditor() {
    editEpoch++; editController?.abort(); editController = null; metadata = null; metadataBusy = false;
    $("user-organization-form").reset(); $("user-organization-group").replaceChildren();
    message("user-organization-status", ""); editorBusy(false);
  }
  function reset() {
    epoch++; controller?.abort(); controller = null; loading = false; changeBusy = false;
    groups = []; rows = []; profiles = []; inventoryUsers = []; selected.clear(); nextAfter = null; editGroup = null;
    fillGroups($("groups-filter"), "", true);
    $("groups-filters").reset(); $("groups-users").replaceChildren(); $("group-manager-list").replaceChildren();
    $("group-manager-form").reset(); $("groups-more").hidden = true; $("groups-policy").replaceChildren();
    $("groups-manage").hidden = true; $("groups-policy-controls").hidden = true;
    message("groups-status", "Groups have not been loaded."); message("group-manager-status", "");
    for (const element of manager.querySelectorAll("input,button")) element.disabled = false;
    if (manager.open) manager.close();
    selectionChanged(); resetEditor();
  }
  function fillGroups(select, value, filter = false) {
    select.replaceChildren();
    const option = (id, name) => { const node = document.createElement("option"); node.value = id; node.textContent = name; select.append(node); };
    if (filter) option("", "All groups");
    option(filter ? "ungrouped" : "", "Ungrouped");
    for (const group of groups) option(group.id, `${group.name}${filter ? " · " + group.member_count : ""}`);
    if ([...select.options].some(option => option.value === value)) select.value = value;
  }
  function inventory(users, availableProfiles) {
    if (!allowed()) return;
    inventoryUsers = users; profiles = availableProfiles;
    const select = $("groups-policy"), previous = select.value;
    select.replaceChildren();
    for (const profile of profiles) { const option = document.createElement("option"); option.value = profile; option.textContent = globalThis.portalPolicies?.label?.(profile) || profile; select.append(option); }
    if (profiles.includes(previous)) select.value = previous;
    selectionChanged();
  }
  function renderRows() {
    const list = $("groups-users"); list.replaceChildren();
    for (const user of rows) {
      const tr = document.createElement("tr"), name = document.createElement("td"), group = document.createElement("td"), notes = document.createElement("td"), actions = document.createElement("td");
      const label = document.createElement("label"); label.className = "organization-user";
      if (writable()) {
        const check = document.createElement("input"); check.type = "checkbox"; check.checked = selected.has(user.account_id);
        check.setAttribute("aria-label", "Select VPN user " + user.username);
        check.addEventListener("change", () => {
          if (!writable()) return;
          if (check.checked && selected.size >= 25) { check.checked = false; message("groups-status", "Select up to 25 users per batch. Review and apply this batch before choosing more.", true); return; }
          if (check.checked) selected.set(user.account_id, { username: user.username, account_id: user.account_id }); else selected.delete(user.account_id);
          selectionChanged();
        }); label.append(check);
      }
      const username = document.createElement("strong"); username.textContent = user.username; label.append(username); name.append(label);
      const badge = document.createElement("span"); badge.className = "group-badge"; badge.textContent = user.group_name || "Ungrouped"; group.append(badge);
      notes.textContent = user.notes || "—"; notes.className = "organization-notes";
      if (writable()) {
        const button = document.createElement("button"); button.type = "button"; button.className = "secondary-button"; button.textContent = "Edit";
        button.addEventListener("click", () => {
          if (!writable()) return;
          const live = inventoryUsers.find(item => item.username === user.username && item.managed_by_portal);
          openVpnUserProfileEditor(user.username, live?.profile, profiles, live?.enabled, live?.expires_at, user.account_id);
        }); actions.append(button);
      } else actions.textContent = "Read only";
      tr.append(name, group, notes, actions); list.append(tr);
    }
    if (!rows.length) { const tr = document.createElement("tr"), cell = document.createElement("td"); cell.colSpan = 4; cell.textContent = "No managed users match these filters."; tr.append(cell); list.append(tr); }
    $("groups-more").hidden = !nextAfter; selectionChanged();
  }
  async function open(more = false) {
    if (!allowed() || panel.hidden) return;
    const generation = portalGeneration, request = ++epoch;
    controller?.abort(); controller = new AbortController(); loading = true;
    if (!more) { selected.clear(); rows = []; nextAfter = null; $("groups-users").replaceChildren(); }
    $("groups-manage").hidden = currentRole !== "owner"; $("groups-policy-controls").hidden = !writable();
    message("groups-status", "Loading groups and user notes…"); selectionChanged();
    try {
      const groupData = await api("/api/user-groups", "GET", undefined, controller.signal);
      if (!current(generation, request)) return;
      groups = groupData.groups; fillGroups($("groups-filter"), $("groups-filter").value, true);
      const params = new URLSearchParams({ limit: "25" });
      if ($("groups-search").value.trim()) params.set("q", $("groups-search").value.trim());
      if ($("groups-filter").value) params.set("group_id", $("groups-filter").value);
      if (more && nextAfter) params.set("after", nextAfter);
      const data = await api("/api/vpn-user-metadata?" + params, "GET", undefined, controller.signal);
      if (!current(generation, request)) return;
      rows = more ? [...rows, ...data.users] : data.users; nextAfter = data.next_after || null;
      renderRows(); if (manager.open) renderManager();
      message("groups-status", `${rows.length} matching user(s) loaded${nextAfter ? "; more available" : ""}. Notes are visible only to administrators.`);
    } catch { if (current(generation, request)) { rows = []; nextAfter = null; selected.clear(); renderRows(); message("groups-status", "Groups could not be loaded. Check your connection and sign-in, then refresh.", true); } }
    finally { if (request === epoch) { loading = false; selectionChanged(); } }
  }
  function renderManager() {
    const list = $("group-manager-list"); list.replaceChildren();
    for (const group of groups) {
      const item = document.createElement("li"), name = document.createElement("span"), edit = document.createElement("button"), remove = document.createElement("button");
      name.textContent = `${group.name} · ${group.member_count} user(s)`;
      edit.type = remove.type = "button"; edit.className = "secondary-button"; remove.className = "delete-button"; edit.textContent = "Rename"; remove.textContent = "Delete";
      edit.addEventListener("click", () => { if (currentRole !== "owner" || changeBusy) return; editGroup = group; $("group-manager-name").value = group.name; $("group-manager-name").focus(); });
      remove.addEventListener("click", () => { if (currentRole !== "owner" || changeBusy || !window.confirm(`Delete group “${group.name}”? Its users and notes will be preserved.`)) return; void changeGroup("DELETE", group); });
      item.append(name, edit, remove); list.append(item);
    }
  }
  async function changeGroup(method, group = null) {
    if (currentRole !== "owner" || !manager.open || changeBusy) return;
    const generation = portalGeneration;
    changeBusy = true; for (const element of manager.querySelectorAll("input,button")) element.disabled = true;
    const payload = { ...(method === "DELETE" ? {} : { name: $("group-manager-name").value.trim() }), ...(group ? { expected_revision: group.revision } : {}) };
    try {
      await api("/api/user-groups" + (group ? "/" + encodeURIComponent(group.id) : ""), method, payload);
      if (currentRole !== "owner" || generation !== portalGeneration || !manager.open) return;
      editGroup = null; $("group-manager-form").reset(); await open();
      if (currentRole === "owner" && generation === portalGeneration && manager.open) message("group-manager-status", "Group saved. User access was not changed.");
    } catch (error) { if (currentRole === "owner" && generation === portalGeneration && manager.open) message("group-manager-status", explain(error.message), true); }
    finally { if (generation === portalGeneration && currentRole === "owner") { changeBusy = false; for (const element of manager.querySelectorAll("input,button")) element.disabled = false; } }
  }
  async function openEditor(username, expectedId = null) {
    if (!writable() || !editor.open || profileEditingUsername !== username) return;
    resetEditor(); const generation = portalGeneration, request = editEpoch;
    editController = new AbortController(); message("user-organization-status", "Loading group and notes…");
    const valid = () => writable() && editor.open && profileEditingUsername === username && generation === portalGeneration && request === editEpoch;
    try {
      const [groupData, data] = await Promise.all([api("/api/user-groups", "GET", undefined, editController.signal), api("/api/vpn-user-metadata/" + encodeURIComponent(username), "GET", undefined, editController.signal)]);
      if (!valid()) return;
      if (expectedId && data.account_id !== expectedId) throw new Error("user_metadata_account_changed");
      groups = groupData.groups; metadata = data; fillGroups($("user-organization-group"), data.group_id || ""); $("user-organization-notes").value = data.notes;
      if (typeof confirmVpnUserEditorIdentity === "function") confirmVpnUserEditorIdentity(username, data.account_id);
      message("user-organization-status", "Group and notes are stored separately from VPN settings."); editorBusy(!!editor.dataset.busy);
    } catch (error) { if (valid()) { metadata = null; editorBusy(false); message("user-organization-status", explain(error.message), true); } }
  }
  $("user-organization-form").addEventListener("submit", async event => {
    event.preventDefault(); if (!writable() || !metadata || metadataBusy || editor.dataset.busy || !editor.open) return;
    const target = metadata, generation = portalGeneration, request = editEpoch;
    const valid = () => writable() && editor.open && generation === portalGeneration && request === editEpoch && metadata === target;
    const payload = { expected_account_id: target.account_id, expected_revision: target.revision, group_id: $("user-organization-group").value || null, notes: $("user-organization-notes").value };
    metadataBusy = true; setVpnUserEditorBusy(true); message("user-organization-status", "Saving group and notes…");
    try {
      const data = await api("/api/vpn-user-metadata/" + encodeURIComponent(target.username), "PUT", payload, editController.signal);
      if (!valid()) return; metadata = data; message("user-organization-status", "Group and notes saved. VPN access is unchanged.");
      if (!panel.hidden) void open();
    } catch (error) { if (valid()) message("user-organization-status", explain(error.message), true); }
    finally { if (generation === portalGeneration && request === editEpoch && editor.open) { metadataBusy = false; setVpnUserEditorBusy(false); } }
  });
  $("groups-filters").addEventListener("submit", event => { event.preventDefault(); void open(); });
  $("groups-filter").addEventListener("change", () => { void open(); });
  $("groups-refresh").addEventListener("click", () => { void open(); });
  $("groups-more").addEventListener("click", () => { if (!loading) void open(true); });
  $("groups-policy").addEventListener("change", selectionChanged);
  $("groups-select-page").addEventListener("click", () => { if (!writable()) return; if (rows.length > 25) { message("groups-status", "More than 25 users are displayed. Select a batch manually using the checkboxes.", true); return; } selected.clear(); for (const row of rows) selected.set(row.account_id, { username: row.username, account_id: row.account_id }); renderRows(); });
  $("groups-clear-selection").addEventListener("click", () => { selected.clear(); renderRows(); });
  $("groups-policy-review").addEventListener("click", () => {
    if (!writable() || loading || selected.size === 0 || selected.size > 25) return;
    const accounts = [...selected.values()], profile = $("groups-policy").value;
    if (!profiles.includes(profile)) return;
    setActiveView("users"); void globalThis.portalBulkUsers?.reviewGroupPolicy(accounts, profile);
  });
  $("groups-manage").addEventListener("click", () => { if (currentRole !== "owner" || loading) return; editGroup = null; $("group-manager-form").reset(); renderManager(); message("group-manager-status", ""); manager.showModal(); });
  $("group-manager-close").addEventListener("click", () => { if (!changeBusy) manager.close(); });
  manager.addEventListener("cancel", event => { if (changeBusy) event.preventDefault(); });
  $("group-manager-form").addEventListener("submit", event => { event.preventDefault(); if ($("group-manager-form").reportValidity()) void changeGroup(editGroup ? "PUT" : "POST", editGroup); });
  $("group-manager-new").addEventListener("click", () => { if (changeBusy) return; editGroup = null; $("group-manager-form").reset(); });
  const lifecycle = () => { if (!allowed() || portalCard.hidden) reset(); };
  new MutationObserver(lifecycle).observe(document.body, { attributes: true, attributeFilter: ["class"] });
  new MutationObserver(lifecycle).observe(portalCard, { attributes: true, attributeFilter: ["hidden"] });
  globalThis.portalGroups = { open, reset, inventory, openEditor, resetEditor, editorBusy };
})();
