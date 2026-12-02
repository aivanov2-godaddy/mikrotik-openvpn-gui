const { test, expect } = require('@playwright/test');
const { execFileSync } = require('node:child_process');

const qrUrl = 'https://vpn.example.test/share/synthetic-token';
const validQrSvg = execFileSync('python', ['-c', `from qr import svg; print(svg('${qrUrl}'))`], { encoding: 'utf8' }).trim();
const validZip = execFileSync('python', ['-c', 'import io,sys,zipfile; b=io.BytesIO(); z=zipfile.ZipFile(b,"w"); z.writestr("test.ovpn","synthetic-profile"); z.close(); sys.stdout.buffer.write(b.getvalue())']);

test.beforeEach(async ({ page }) => {
  await page.clock.setFixedTime(new Date('2026-10-03T12:00:00.000Z'));
  await page.addInitScript(() => {
    Object.defineProperty(window, 'EventSource', { configurable: true, value: undefined });
  });
  await page.route('**/api/telemetry', (route) => route.fulfill({
    contentType: 'application/json',
    body: JSON.stringify({ transport: 'sse', socketio_enabled: false }),
  }));
  await page.goto('/login');
  await page.getByLabel('Login').fill('admin');
  await page.getByLabel('Password').fill('routerpass');
  await page.getByRole('button', { name: 'Connect' }).click();
  await expect(page).toHaveURL(/\/dashboard$/);
  await expect(page.getByRole('heading', { name: 'VPN at a glance' })).toBeVisible();
});

async function openAndFillUserDialog(page, username) {
  await page.getByRole('link', { name: 'VPN Users', exact: true }).click();
  await page.getByRole('button', { name: 'Add VPN user' }).click();
  const dialog = page.getByRole('dialog', { name: 'Add a person and phone' });
  await dialog.getByLabel('VPN username', { exact: true }).fill(username);
  await dialog.getByLabel('Owner email').fill('synthetic@example.test');
  await dialog.getByLabel('VPN password').fill('synthetic-vpn-password');
  await dialog.getByLabel('Private-key passphrase').fill('synthetic-key-passphrase');
  await dialog.getByLabel('Phone or device').fill('Browser test device');
  await dialog.getByLabel('Reason for creating access').fill('Exercise reviewed delivery behavior');
  return dialog;
}

test('only the reviewed delivery action is labelled create', async ({ page }) => {
  let previews = 0;
  let creates = 0;
  await page.route('**/api/users/preview', async (route) => {
    if (route.request().method() === 'POST') previews += 1;
    await route.continue();
  });
  await page.route('**/api/users', async (route) => {
    if (route.request().method() === 'POST') {
      creates += 1;
      await route.fulfill({ status: 500, body: 'unexpected create' });
    } else await route.continue();
  });
  const dialog = await openAndFillUserDialog(page, 'delivery-label-test');
  await dialog.getByRole('button', { name: 'Review ZIP' }).click();
  await expect(dialog.getByRole('button', { name: 'Create and download' })).toBeVisible();
  await expect(dialog.getByRole('button', { name: 'Review QR' })).toBeVisible();
  await dialog.getByRole('button', { name: 'Review QR' }).click();
  await expect(dialog.getByRole('button', { name: 'Create QR' })).toBeVisible();
  await expect(dialog.getByRole('button', { name: 'Review ZIP' })).toBeVisible();
  expect(previews).toBe(2);
  expect(creates).toBe(0);
});

for (const [label, body] of [
  ['empty object', '{}'], ['null', 'null'], ['invalid JSON', '{'],
  ['empty SVG', JSON.stringify({ download_url: qrUrl, access_code: '1234-5678-9012',
    expires_in: 600, qr_svg: '<svg xmlns="http://www.w3.org/2000/svg"></svg>' })],
]) {
  test(`invalid ${label} QR response warns without allowing a replay`, async ({ page }) => {
    let creates = 0;
    await page.route('**/api/users', async (route) => {
      if (route.request().method() === 'POST') {
        creates += 1;
        await route.fulfill({ status: 200, contentType: 'application/json', body });
      } else await route.continue();
    });
    const dialog = await openAndFillUserDialog(page, 'invalid-qr-test');
    await dialog.getByRole('button', { name: 'Review QR' }).click();
    await dialog.getByRole('button', { name: 'Create QR' }).click();
    await expect(dialog.locator('.form-status')).toContainText('RouterOS may already contain the account');
    await expect(dialog.getByRole('button', { name: 'Create QR' })).toBeDisabled();
    await expect(dialog.getByRole('button', { name: 'Review ZIP' })).toBeDisabled();
    await expect(page.locator('#qr-dialog')).not.toBeVisible();
    await expect(page.getByText('User invalid-qr-test created. QR code ready.')).toHaveCount(0);
    expect(creates).toBe(1);
    await dialog.getByRole('button', { name: 'Cancel' }).click();
    await page.getByRole('button', { name: 'Add VPN user' }).click();
    await expect(dialog.getByRole('button', { name: 'Review QR' })).toBeEnabled();
    expect(creates).toBe(1);
  });
}

test('valid QR response opens the profile only after reviewed create', async ({ page }) => {
  let creates = 0;
  await page.route('**/api/users', async (route) => {
    if (route.request().method() === 'POST') {
      creates += 1;
      await route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify({
        download_url: qrUrl,
        access_code: '1234-5678-9012', expires_in: 600,
        qr_svg: validQrSvg,
      }) });
    } else await route.continue();
  });
  const dialog = await openAndFillUserDialog(page, 'valid-qr-test');
  await dialog.getByRole('button', { name: 'Review QR' }).click();
  expect(creates).toBe(0);
  await dialog.getByRole('button', { name: 'Create QR' }).click();
  await expect(page.locator('#qr-dialog')).toBeVisible();
  await expect(page.locator('[data-qr-access-code]')).toHaveValue('1234-5678-9012');
  expect(creates).toBe(1);
  await page.locator('#qr-dialog').getByRole('button', { name: 'Done' }).click();
  await page.getByRole('button', { name: 'Add VPN user' }).click();
  await expect(dialog.getByRole('button', { name: 'Review QR' })).toBeEnabled();
});

test('create in flight cannot be dismissed and reopened', async ({ page }) => {
  let release;
  let requested;
  const pending = new Promise((resolve) => { release = resolve; });
  const requestStarted = new Promise((resolve) => { requested = resolve; });
  let creates = 0;
  await page.route('**/api/users', async (route) => {
    if (route.request().method() !== 'POST') return route.continue();
    creates += 1;
    requested();
    await pending;
    return route.fulfill({ status: 200, contentType: 'application/json', body: '{}' });
  });
  const dialog = await openAndFillUserDialog(page, 'pending-create-test');
  await dialog.getByRole('button', { name: 'Review QR' }).click();
  await dialog.getByRole('button', { name: 'Create QR' }).click();
  await requestStarted;
  await page.keyboard.press('Escape');
  await expect(dialog).toBeVisible();
  await dialog.evaluate((element) => element.dispatchEvent(new MouseEvent('click', { bubbles: true })));
  await expect(dialog).toBeVisible();
  await expect(dialog.getByRole('button', { name: 'Cancel' })).toBeDisabled();
  release();
  await expect(dialog.locator('.form-status')).toContainText('RouterOS may already contain the account');
  expect(creates).toBe(1);
});

for (const delivery of ['zip', 'qr']) {
test(`live user discovery keeps an in-flight ${delivery} creation and its delivery intact`, async ({ page }) => {
  let release;
  let requested;
  let creates = 0;
  let creating = false;
  const pending = new Promise((resolve) => { release = resolve; });
  const requestStarted = new Promise((resolve) => { requested = resolve; });
  await page.route('**/api/users', async (route) => {
    if (route.request().method() !== 'POST') return route.continue();
    creates += 1;
    creating = true;
    requested();
    await pending;
    await route.fulfill(delivery === 'zip'
      ? { status: 200, contentType: 'application/zip', body: validZip }
      : { status: 200, contentType: 'application/json', body: JSON.stringify({
        download_url: qrUrl, access_code: '1234-5678-9012', expires_in: 600, qr_svg: validQrSvg,
      }) });
  });
  await page.route('**/api/status', async (route) => {
    const response = await route.fetch();
    const payload = await response.json();
    if (creating) {
      payload.users.push({ id: '*NEW', name: 'live-create-test', disabled: false, controls: {} });
      payload.router['cpu-load'] = '31';
    }
    await route.fulfill({ response, json: payload });
  });
  const dialog = await openAndFillUserDialog(page, 'live-create-test');
  const previousTotal = Number(await page.locator('[data-user-total]').first().textContent());
  await dialog.getByRole('button', { name: delivery === 'zip' ? 'Review ZIP' : 'Review QR' }).click();
  await dialog.getByRole('button', { name: delivery === 'zip' ? 'Create and download' : 'Create QR' }).click();
  await requestStarted;
  await page.evaluate(() => { window.__creationPageMarker = 'same-page'; return pollStatus(); });
  await expect(page.locator('[data-user-total]').first()).toHaveText(String(previousTotal + 1));
  await expect(page.locator('[data-router-cpu]')).toHaveText('31%');
  await expect(dialog).toBeVisible();
  expect(await page.evaluate(() => window.__creationPageMarker)).toBe('same-page');
  if (delivery === 'zip') {
    const downloaded = page.waitForEvent('download');
    release();
    const download = await downloaded;
    expect(await download.failure()).toBeNull();
  } else {
    release();
    const qrDialog = page.locator('#qr-dialog');
    await expect(qrDialog).toBeVisible();
    await page.evaluate(() => pollStatus());
    await expect(qrDialog).toBeVisible();
    expect(await page.evaluate(() => window.__creationPageMarker)).toBe('same-page');
    creating = false;
    const reloaded = page.waitForEvent('domcontentloaded');
    await qrDialog.getByRole('button', { name: 'Done' }).click();
    await reloaded;
    expect(await page.evaluate(() => window.__creationPageMarker)).toBeUndefined();
  }
  expect(creates).toBe(1);
});
}

test('create deadline reports an unknown outcome and permits safe inspection', async ({ page }) => {
  let release;
  const pending = new Promise((resolve) => { release = resolve; });
  let creates = 0;
  await page.route('**/api/users', async (route) => {
    if (route.request().method() !== 'POST') return route.continue();
    creates += 1;
    await pending;
    try { await route.abort(); } catch (_) { /* browser already canceled */ }
  });
  const dialog = await openAndFillUserDialog(page, 'timed-out-create');
  await dialog.getByRole('button', { name: 'Review QR' }).click();
  await page.evaluate(() => {
    const original = window.setTimeout;
    window.setTimeout = (fn, delay, ...args) => original(fn, delay === 120000 ? 50 : delay, ...args);
  });
  await dialog.getByRole('button', { name: 'Create QR' }).click();
  await expect(dialog.locator('.form-status')).toContainText('RouterOS may already contain the account');
  await expect(dialog.getByRole('button', { name: 'Create QR' })).toBeDisabled();
  await expect(dialog.getByRole('button', { name: 'Cancel' })).toBeEnabled();
  expect(creates).toBe(1);
  release();
});

test('create 401 is not replayed after a pending session reauthentication', async ({ page }) => {
  let creates = 0;
  await page.route('**/api/users', async (route) => {
    if (route.request().method() !== 'POST') return route.continue();
    creates += 1;
    return route.fulfill({ status: 401, contentType: 'application/json', body: '{"error":"expired"}' });
  });
  const dialog = await openAndFillUserDialog(page, 'reauth-create-test');
  await dialog.getByRole('button', { name: 'Review QR' }).click();
  await page.evaluate(() => {
    sessionReauthentication = new Promise((resolve) => {
      window.finishTestReauthentication = () => { csrf = 'changed-after-401'; resolve(true); };
    });
  });
  await dialog.getByRole('button', { name: 'Create QR' }).click();
  await expect(dialog.locator('.form-status')).toContainText('RouterOS may already contain the account');
  await expect(dialog.getByRole('button', { name: 'Create QR' })).toBeDisabled();
  await page.evaluate(() => window.finishTestReauthentication());
  await page.waitForTimeout(100);
  expect(creates).toBe(1);
  await expect(dialog).toBeVisible();
});

test('preview 401 offers a sign-in instruction without a create', async ({ page }) => {
  let creates = 0;
  await page.route('**/api/users/preview', (route) => route.fulfill({ status: 401, contentType: 'application/json', body: '{}' }));
  await page.route('**/api/users', async (route) => {
    if (route.request().method() === 'POST') creates += 1;
    await route.abort();
  });
  const dialog = await openAndFillUserDialog(page, 'expired-preview');
  await dialog.getByRole('button', { name: 'Review QR' }).click();
  await expect(dialog.locator('.form-status')).toContainText('Close this dialog and sign in again');
  await expect(dialog.getByRole('button', { name: 'Review QR' })).toBeEnabled();
  expect(creates).toBe(0);
});

test('create redirect warns in place without navigating or replaying', async ({ page }) => {
  let creates = 0;
  await page.route('**/api/users', async (route) => {
    if (route.request().method() !== 'POST') return route.continue();
    creates += 1;
    return route.fulfill({ status: 302, headers: { Location: 'https://identity.example.test/login' }, body: '' });
  });
  const dialog = await openAndFillUserDialog(page, 'redirect-create-test');
  await dialog.getByRole('button', { name: 'Review ZIP' }).click();
  const documentInstance = await page.evaluate(() => performance.timeOrigin);
  await dialog.getByRole('button', { name: 'Create and download' }).click();
  await expect(dialog.locator('.form-status')).toContainText('RouterOS may already contain the account');
  await expect(dialog.getByRole('button', { name: 'Create and download' })).toBeDisabled();
  expect(await page.evaluate(() => performance.timeOrigin)).toBe(documentInstance);
  expect(creates).toBe(1);
});

for (const kind of ['network failure', 'server error', 'empty ZIP', 'intermediary timeout', 'unstructured bad request', 'shaped stale review']) {
  test(`${kind} after create warns and prevents replay`, async ({ page }) => {
    let creates = 0;
    await page.route('**/api/users', async (route) => {
      if (route.request().method() !== 'POST') return route.continue();
      creates += 1;
      if (kind === 'network failure') return route.abort('connectionreset');
      if (kind === 'server error') return route.fulfill({ status: 502, contentType: 'application/json', body: '{"error":"synthetic error"}' });
      if (kind === 'intermediary timeout') return route.fulfill({ status: 408, body: '' });
      if (kind === 'unstructured bad request') return route.fulfill({ status: 400, contentType: 'text/plain', body: 'Bad request' });
      if (kind === 'shaped stale review') return route.fulfill({ status: 409, contentType: 'application/json', body: '{"code":"routeros.review_stale","error":"Review again"}' });
      return route.fulfill({ status: 200, contentType: 'application/zip', body: '' });
    });
    const dialog = await openAndFillUserDialog(page, 'unknown-create-test');
    await dialog.getByRole('button', { name: 'Review ZIP' }).click();
    await dialog.getByRole('button', { name: 'Create and download' }).click();
    await expect(dialog.locator('.form-status')).toContainText('RouterOS may already contain the account');
    await expect(dialog.getByRole('button', { name: 'Create and download' })).toBeDisabled();
    expect(creates).toBe(1);
  });
}

test('valid ZIP response is downloaded after reviewed create', async ({ page }) => {
  let creates = 0;
  await page.route('**/api/users', async (route) => {
    if (route.request().method() !== 'POST') return route.continue();
    creates += 1;
    return route.fulfill({ status: 200, contentType: 'application/zip', body: validZip });
  });
  const dialog = await openAndFillUserDialog(page, 'valid-zip-test');
  await dialog.getByRole('button', { name: 'Review ZIP' }).click();
  expect(creates).toBe(0);
  const download = page.waitForEvent('download');
  await dialog.getByRole('button', { name: 'Create and download' }).click();
  expect((await download).suggestedFilename()).toBe('valid-zip-test.zip');
  expect(creates).toBe(1);
});

test('a successful non-profile response does not look like a completed user creation', async ({ page }) => {
  await page.getByRole('link', { name: 'VPN Users', exact: true }).click();
  await page.getByRole('button', { name: 'Add VPN user' }).click();
  const dialog = page.getByRole('dialog', { name: 'Add a person and phone' });
  await dialog.getByLabel('VPN username', { exact: true }).fill('response-check');
  await dialog.getByLabel('Owner email').fill('response-check@example.test');
  await dialog.getByLabel('VPN password').fill('synthetic-vpn-password');
  await dialog.getByLabel('Private-key passphrase').fill('synthetic-key-passphrase');
  await dialog.getByLabel('Phone or device').fill('Browser test device');
  await dialog.getByLabel('Reason for creating access').fill('Exercise invalid profile response handling');
  await dialog.getByRole('button', { name: 'Review ZIP' }).click();
  await expect(dialog.locator('[data-create-review]')).toBeVisible();

  await page.route('**/api/users', async (route) => {
    if (route.request().method() !== 'POST') return route.continue();
    await route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify({ ok: true }) });
  });
  let downloads = 0;
  page.on('download', () => { downloads += 1; });
  const documentInstance = await page.evaluate(() => performance.timeOrigin);
  const created = page.waitForResponse((response) => (
    response.request().method() === 'POST'
    && new URL(response.url()).pathname === '/api/users'
  ));
  await dialog.getByRole('button', { name: 'Create and download' }).click();
  expect((await created).status()).toBe(200);

  await expect(dialog.locator('.form-status')).toContainText('reviewed profile response was invalid');
  await expect(dialog).toBeVisible();
  expect(await page.evaluate(() => performance.timeOrigin)).toBe(documentInstance);
  expect(downloads).toBe(0);
  await expect(page.getByText('User response-check created and profile downloaded.')).toHaveCount(0);
});
