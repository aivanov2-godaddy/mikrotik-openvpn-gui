const { test, expect } = require('@playwright/test');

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
