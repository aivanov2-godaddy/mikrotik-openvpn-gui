const { test, expect } = require('@playwright/test');

for (const failedType of ['submit', 'input']) {
test(`failed ${failedType}-handler initialization keeps the form open without making requests`, async ({ page }) => {
  let observedFailure = false;
  let userPosts = 0;
  page.on('pageerror', (error) => {
    if (error.message.includes('synthetic add form binding failure')) observedFailure = true;
  });
  await page.addInitScript((failedType) => {
    const add = EventTarget.prototype.addEventListener;
    EventTarget.prototype.addEventListener = function (type, listener, options) {
      if (this instanceof HTMLFormElement && this.id === 'add-form' && type === failedType) {
        throw new Error('synthetic add form binding failure');
      }
      return add.call(this, type, listener, options);
    };
    Object.defineProperty(window, 'EventSource', { configurable: true, value: undefined });
  }, failedType);
  await page.route('**/api/users**', async (route) => {
    if (route.request().method() === 'POST') {
      userPosts += 1;
      await route.fulfill({ status: 500, body: 'unexpected request' });
    } else await route.continue();
  });
  await page.goto('/login');
  await page.getByLabel('Login').fill('admin');
  await page.getByLabel('Password').fill('routerpass');
  await page.getByRole('button', { name: 'Connect' }).click();
  await expect(page).toHaveURL(/\/dashboard$/);
  expect(observedFailure).toBe(true);
  await page.getByRole('link', { name: 'VPN Users', exact: true }).click();
  await page.getByRole('button', { name: 'Add VPN user' }).click();
  const dialog = page.getByRole('dialog', { name: 'Add a person and phone' });
  await expect(dialog.locator('[data-add-init-status]')).toContainText('refresh the dashboard');
  await expect(dialog.getByRole('button', { name: 'Review QR' })).toBeDisabled();
  await expect(dialog.getByRole('button', { name: 'Review ZIP' })).toBeDisabled();
  await dialog.getByLabel('VPN username', { exact: true }).fill('synthetic-user');
  await dialog.getByLabel('Owner email').fill('synthetic@example.test');
  await dialog.getByLabel('VPN password').fill('synthetic-password');
  await dialog.getByLabel('Private-key passphrase').fill('synthetic-passphrase');
  await dialog.getByLabel('Phone or device').fill('Synthetic device');
  await dialog.getByLabel('Reason for creating access').fill('Synthetic initialization test');
  await dialog.getByLabel('Reason for creating access').press('Enter');
  await expect(dialog).toBeVisible();
  expect(userPosts).toBe(0);
});
}
