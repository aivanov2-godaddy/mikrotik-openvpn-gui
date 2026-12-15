/* Credentials from CSV remain in memory only, and never enter preview markup. */
function parseBulkCsv(text) {
  if (typeof text !== "string" || text.length > 65536) throw new Error("CSV must be smaller than 64 KB.");
  const records = []; let row = [], field = "", quoted = false, closed = false;
  const cell = () => { row.push(field); field = ""; closed = false; };
  const line = () => { cell(); if (row.some(value => value !== "")) records.push(row); row = []; };
  text = text.replace(/^\uFEFF/, "");
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (quoted) {
      if (ch === '"' && text[i + 1] === '"') { field += '"'; i++; }
      else if (ch === '"') { quoted = false; closed = true; }
      else field += ch;
    } else if (ch === ",") cell();
    else if (ch === "\r" || ch === "\n") { line(); if (ch === "\r" && text[i + 1] === "\n") i++; }
    else if (ch === '"' && !field && !closed) quoted = true;
    else { if (closed || ch === '"') throw new Error("Malformed CSV quoting."); field += ch; }
  }
  if (quoted) throw new Error("Unclosed CSV quote.");
  if (field || row.length || closed) line();
  const headers = (records.shift() || []).map(value => value.trim().toLowerCase());
  if (headers.length !== 3 || new Set(headers).size !== 3 || !["username", "email", "password"].every(key => headers.includes(key))) throw new Error("CSV headers must be username,email,password.");
  if (!records.length || records.length > 25) throw new Error("Import between 1 and 25 users at a time.");
  return records.map(values => {
    if (values.length !== 3) throw new Error("Every CSV row must have exactly three fields.");
    return Object.fromEntries(headers.map((key, index) => [key, values[index]]));
  });
}

(() => {
  "use strict";
  const $ = id => document.getElementById(id);
  if (!$('bulk-action')) return;
  const selected = new Set(), expectedIds = new Map(); let available = [], plan = null, serial = 0, controller = null, applying = false;
  const action = $('bulk-action'), dialog = $('bulk-dialog'), status = $('bulk-status');
  const result = $('bulk-result'), list = $('bulk-rows'), apply = $('bulk-apply');
  const current = (generation, request) => ["owner", "operator"].includes(currentRole) && generation === portalGeneration && request === serial;
  const statusText = text => { status.textContent = text; };
  const busyControls = value => { for (const element of document.querySelectorAll?.('.bulk-controls input,.bulk-controls select,.bulk-controls button,.bulk-check input') || []) element.disabled = value; };
  const explain = code => ({ bulk_target_changed: "This account was replaced. Review a new preview.", bulk_duplicate_username: "Duplicate username in this batch.", bulk_duplicate_email: "Duplicate email in this batch.", vpn_user_exists: "Username or email already exists.", vpn_email_reserved: "The owner email is reserved.", vpn_user_not_found: "Managed account not found.", vpn_user_expired: "Extend or clear expiry before activating.", password_length_invalid: "Use a unique password with 12–127 printable ASCII characters.", vpn_username_invalid: "Invalid username.", vpn_email_invalid: "Invalid email.", vpn_user_routeros_mismatch: "Router ownership could not be verified.", vpn_user_operation_in_progress: "Another operation is in progress." }[code] || messages[code] || "Could not verify this change. Refresh before retrying.");
  const clearPlan = () => { if (plan) for (const row of plan.payload.rows) if ('password' in row) row.password = ''; plan = null; apply.disabled = true; };
  const invalidate = () => { if (!applying) { serial++; controller?.abort(); clearPlan(); } };
  function count() { statusText(selected.size + " user" + (selected.size === 1 ? "" : "s") + " selected. Preview before applying changes."); }
  function reset() {
    serial++; controller?.abort(); controller = null; selected.clear(); expectedIds.clear(); available = []; clearPlan(); applying = false; busyControls(false); $('bulk-disconnect').disabled = false;
    $('bulk-file').value = ''; $('bulk-expiry').value = ''; list.replaceChildren(); result.textContent = ''; dialog.close();
    apply.disabled = true; $('bulk-close').disabled = false; $('bulk-preview').disabled = false; count();
  }
  function inventory(users, profiles) {
    if (!["owner", "operator"].includes(currentRole)) return;
    available = users.filter(user => user.managed_by_portal && user.username).map(user => user.username);
    for (const name of selected) if (!available.includes(name)) { selected.delete(name); expectedIds.delete(name); }
    users.forEach((user, index) => {
      const first = userList.children[index]?.querySelector('td');
      if (!first || !available.includes(user.username)) return;
      const label = document.createElement('label'); label.className = 'bulk-check';
      const input = document.createElement('input'); input.type = 'checkbox'; input.checked = selected.has(user.username); input.disabled = applying;
      input.setAttribute('aria-label', 'Select VPN user ' + user.username);
      input.addEventListener('change', () => {
        if (input.checked && selected.size >= 25) { input.checked = false; statusText('Select up to 25 users per batch.'); return; }
        if (input.checked) selected.add(user.username); else { selected.delete(user.username); expectedIds.delete(user.username); }
        invalidate(); count();
      });
      label.append(input); first.prepend(label);
    });
    const previous = $('bulk-profile').value; $('bulk-profile').replaceChildren();
    for (const value of profiles) { const option = document.createElement('option'); option.value = value; option.textContent = globalThis.portalPolicies?.label?.(value) || value; $('bulk-profile').append(option); }
    if (profiles.includes(previous)) $('bulk-profile').value = previous;
    if (!applying) count();
  }
  function fields() {
    invalidate();
    for (const key of ['profile', 'expiry', 'file']) $("bulk-" + key + "-wrap").hidden = action.value !== (key === 'file' ? 'import' : key);
    $('bulk-template').hidden = action.value !== 'import'; $('bulk-file').value = ''; count();
  }
  function showRows(rows) {
    list.replaceChildren();
    for (const row of rows) {
      const tr = document.createElement('tr'), name = document.createElement('td'), state = document.createElement('td');
      name.textContent = row.username; state.textContent = row.valid ? 'Ready' : explain(row.error); tr.append(name, state); list.append(tr);
    }
  }
  async function preview() {
    if (!["owner", "operator"].includes(currentRole) || applying) return;
    const generation = portalGeneration, request = ++serial;
    controller?.abort(); controller = new AbortController(); clearPlan(); $('bulk-preview').disabled = true;
    try {
      let rows;
      if (action.value === 'import') {
        const file = $('bulk-file').files[0];
        if (!file || file.size > 65536) throw new Error('Choose a CSV file smaller than 64 KB.');
        rows = parseBulkCsv(await file.text());
      } else rows = [...selected].map(username => ({ username }));
      if (!current(generation, request)) return;
      if (!rows.length) throw new Error('Select at least one user.');
      const payload = { action: action.value, rows };
      if (payload.action === 'profile') payload.profile = $('bulk-profile').value;
      if (payload.action === 'expiry') {
        payload.expires_at = $('bulk-expiry').value ? Math.floor(new Date($('bulk-expiry').value).getTime() / 1000) : null;
        if (payload.expires_at !== null && (!Number.isSafeInteger(payload.expires_at) || payload.expires_at <= Date.now() / 1000)) throw new Error('Choose a future expiry, or leave it empty to clear expiry.');
      }
      const encoded = JSON.stringify(payload);
      if (new TextEncoder().encode(encoded).length > 15000) throw new Error('This batch is too large. Import fewer users.');
      statusText('Validating selected users…');
      const response = await fetch('/api/vpn-users/bulk/preview', { method: 'POST', headers: { 'Content-Type': 'application/json', 'x-csrf-token': csrfToken }, body: encoded, signal: controller.signal, cache: 'no-store' });
      if (!current(generation, request)) return;
      if (response.status === 401) { await initializePortal(); return; }
      const body = await responseJson(response);
      if (!current(generation, request)) return;
      if (!response.ok) throw new Error(explain(body.error));
      if (!Array.isArray(body.rows) || body.rows.length !== rows.length) throw new Error('Preview could not be verified.');
      if (payload.action !== 'import' && body.rows.some((row, index) => row.username !== rows[index].username || (expectedIds.has(row.username) && row.account_id !== expectedIds.get(row.username)))) throw new Error('A selected account was replaced. Reload Groups and review a new selection.');
      const valid = body.valid === true && body.rows.every(row => row.valid === true && (payload.action === 'import' || typeof row.account_id === 'string'));
      plan = valid ? { payload, rows: body.rows, generation, request } : null;
      showRows(body.rows); $('bulk-title').textContent = payload.action === 'import' ? 'Review user import' : 'Review bulk changes';
      $('bulk-summary').textContent = rows.length + ' user(s) · ' + payload.action + (payload.profile ? ' · ' + payload.profile : '') + (payload.action === 'expiry' ? (payload.expires_at ? ' · Expires ' + new Date(payload.expires_at * 1000).toLocaleString() : ' · Clear expiry') : '') + '. Changes run individually; successful changes remain applied if another fails.';
      $('bulk-disconnect-wrap').hidden = payload.action !== 'suspend'; $('bulk-disconnect').checked = false;
      apply.disabled = !valid; result.textContent = valid ? 'Review every row, then apply.' : 'Fix the invalid rows and preview again. Nothing has changed.';
      if (!dialog.open) dialog.showModal(); statusText('Preview ready. Nothing has changed.');
    } catch (error) { if (current(generation, request)) statusText(error.message || 'Preview failed.'); }
    finally { if (current(generation, request)) $('bulk-preview').disabled = false; }
  }
  async function execute() {
    if (!plan || applying || !current(plan.generation, plan.request)) return;
    const work = plan, disconnect = $('bulk-disconnect').checked; plan = null; applying = true; busyControls(true); $('bulk-disconnect').disabled = true; apply.disabled = true; $('bulk-close').disabled = true;
    let succeeded = 0;
    for (const tr of list.children) tr.children[1].textContent = "Not attempted";
    for (let i = 0; i < work.payload.rows.length; i++) {
      if (!current(work.generation, work.request)) break;
      const row = work.payload.rows[i], target = work.rows[i];
      const cell = list.children[i].children[1]; cell.textContent = 'Applying…';
      let path = '/api/vpn-users/' + encodeURIComponent(target.username), method = 'PATCH', body;
      if (work.payload.action === 'import') { path = '/api/vpn-users'; method = 'POST'; body = { username: row.username.trim(), email: row.email.trim(), password: row.password, password_confirmation: row.password }; }
      else if (work.payload.action === 'profile') body = { profile: work.payload.profile };
      else if (work.payload.action === 'expiry') { path += '/expiry'; body = { expires_at: work.payload.expires_at }; }
      else { path += '/state'; body = { enabled: work.payload.action === 'activate', disconnect_sessions: work.payload.action === 'suspend' && disconnect }; }
      try {
        const headers = { 'Content-Type': 'application/json', 'x-csrf-token': csrfToken };
        if (target.account_id) headers['x-vpn-account-id'] = target.account_id;
        const response = await fetch(path, { method, headers, body: JSON.stringify(body), signal: controller.signal, cache: 'no-store' });
        if (!current(work.generation, work.request)) break;
        if (response.status === 401 || response.status === 403) { cell.textContent = 'Authorization changed; stopped.'; break; }
        const reply = await responseJson(response);
        if (!current(work.generation, work.request)) break;
        if (response.ok) { succeeded++; cell.textContent = 'Applied and verified'; }
        else cell.textContent = explain(reply.error);
      } catch { if (current(work.generation, work.request)) cell.textContent = 'Result unverified. Refresh before retrying.'; }
      finally { if ('password' in row) row.password = ''; }
    }
    // Drop any remaining credential references, including after logout/abort.
    for (const row of work.payload.rows) if ('password' in row) row.password = '';
    if (!current(work.generation, work.request)) return;
    applying = false; busyControls(false); $('bulk-disconnect').disabled = false; $('bulk-close').disabled = false; $('bulk-file').value = '';
    result.textContent = succeeded + ' of ' + work.rows.length + ' changes verified. Review each result; preview again before retrying.';
    await refreshInventory();
  }
  async function reviewGroupPolicy(accounts, profile) {
    if (!["owner", "operator"].includes(currentRole) || applying || !Array.isArray(accounts) || !accounts.length || accounts.length > 25) return;
    if (new Set(accounts.map(row => row.username)).size !== accounts.length || accounts.some(row => typeof row.username !== 'string' || typeof row.account_id !== 'string' || !row.account_id)) return;
    if (![...$('bulk-profile').options].some(option => option.value === profile)) { statusText('That profile is no longer available. Refresh before reviewing.'); return; }
    selected.clear(); expectedIds.clear();
    for (const row of accounts) { selected.add(row.username); expectedIds.set(row.username, row.account_id); }
    action.value = 'profile'; $('bulk-profile').value = profile; fields();
    await preview();
  }
  window.portalBulkUsers = { reset, inventory, reviewGroupPolicy };
  action.addEventListener('change', fields);
  for (const id of ['bulk-file', 'bulk-profile', 'bulk-expiry']) $(id).addEventListener('change', invalidate);
  $('bulk-preview').addEventListener('click', () => void preview());
  apply.addEventListener('click', () => void execute());
  $('bulk-close').addEventListener('click', () => { clearPlan(); list.replaceChildren(); $('bulk-file').value = ''; dialog.close(); });
  dialog.addEventListener('cancel', event => { if (applying) event.preventDefault(); else { clearPlan(); $('bulk-file').value = ''; } });
  $('bulk-clear').addEventListener('click', () => { selected.clear(); expectedIds.clear(); invalidate(); void refreshInventory(); });
  $('bulk-select-visible').addEventListener('click', () => { selected.clear(); expectedIds.clear(); for (const name of available.slice(0, 25)) selected.add(name); invalidate(); void refreshInventory(); });
  $('bulk-template').addEventListener('click', () => {
    const url = URL.createObjectURL(new Blob(['username,email,password\r\nexample.user,person@example.test,\r\n'], { type: 'text/csv' }));
    const a = document.createElement('a'); a.href = url; a.download = 'vpn-users-template.csv'; a.click(); setTimeout(() => URL.revokeObjectURL(url), 1000);
  });
  fields();
})();
