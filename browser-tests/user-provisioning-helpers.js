const fs = require('node:fs/promises');
const { expect } = require('@playwright/test');

function pemMarker(boundary, label) {
  return ['-----', boundary, ' ', label, '-----'].join('');
}

// This synthetic fixture exercises the direct .ovpn response envelope and the
// UI's plaintext-key checks. It is not a cryptographically valid VPN profile.
const syntheticProfileEnvelope = [
  'client',
  'dev tun',
  'proto udp',
  'remote vpn.example.test 1194',
  '<ca>',
  '-----BEGIN CERTIFICATE-----',
  'SYNTHETIC_CA_CERTIFICATE_CONTENT_FOR_BROWSER_REGRESSION_ONLY',
  '-----END CERTIFICATE-----',
  '</ca>',
  '<cert>',
  '-----BEGIN CERTIFICATE-----',
  'SYNTHETIC_CLIENT_CERTIFICATE_CONTENT_FOR_BROWSER_REGRESSION_ONLY',
  '-----END CERTIFICATE-----',
  '</cert>',
  '<key>',
  pemMarker('BEGIN', 'RSA PRIVATE KEY'),
  'SYNTHETIC_UNENCRYPTED_PRIVATE_KEY_CONTENT_FOR_BROWSER_REGRESSION_ONLY',
  pemMarker('END', 'RSA PRIVATE KEY'),
  '</key>',
  'verb 3',
  '',
].join('\n');

async function signInAsAdmin(page) {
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
}

async function openAddUserDialog(page) {
  await page.getByRole('link', { name: 'VPN Users', exact: true }).click();
  await page.locator('[data-view="vpn-users"] [data-open-add]').click();
  return page.locator('#add-dialog');
}

async function fillSimpleAddUser(dialog, username, { optional = true } = {}) {
  await dialog.getByLabel('VPN username', { exact: true }).fill(username);
  await dialog.locator('[name="password"]').fill('synthetic-vpn-password');
  if (optional) {
    await dialog.locator('details.optional-user-details > summary').click();
    await dialog.getByLabel('Owner email').fill('synthetic@example.test');
    await dialog.getByLabel('Device name').fill('Browser test device');
    await dialog.getByLabel('Note').fill('Synthetic browser regression');
  }
}

async function openFirstUserProfileDialog(page) {
  await page.getByRole('link', { name: 'VPN Users', exact: true }).click();
  const card = page.locator('.user-card').first();
  const user = {
    id: await card.getAttribute('data-user-id'),
    name: await card.getAttribute('data-user-name'),
  };
  expect(user.id).toBeTruthy();
  expect(user.name).toBeTruthy();
  await card.locator('[data-download-profile]').click();
  return { dialog: page.locator('#profile-dialog'), user };
}

async function readSyntheticDownload(download) {
  const path = await download.path();
  if (!path) throw new Error('The browser did not save the synthetic download.');
  return fs.readFile(path);
}

module.exports = {
  fillSimpleAddUser,
  openAddUserDialog,
  openFirstUserProfileDialog,
  pemMarker,
  readSyntheticDownload,
  signInAsAdmin,
  syntheticProfileEnvelope,
};
