const { test, expect } = require('@playwright/test');
const { openAddUserDialog, signInAsAdmin } = require('./user-provisioning-helpers');

for (const failedType of ['submit']) {
  test(`failed ${failedType}-handler initialization keeps Add user disabled without making requests`, async ({ page }) => {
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
    }, failedType);
    await page.route('**/api/users**', async (route) => {
      if (route.request().method() === 'POST') {
        userPosts += 1;
        await route.fulfill({ status: 500, body: 'unexpected request' });
      } else await route.continue();
    });
    await signInAsAdmin(page);
    const dialog = await openAddUserDialog(page);
    await expect(dialog).toBeVisible();
    expect(observedFailure).toBe(true);
    await expect(dialog.locator('[data-add-init-status]')).toBeVisible();
    const form = dialog.locator('#add-form');
    await expect(form.locator('[name="workflow"]')).toHaveValue('simple');
    await expect(form.locator('[name="delivery"]')).toHaveValue('ovpn');
    await expect(form.getByRole('button', { name: 'Add user', exact: true })).toBeDisabled();
    await expect(form.locator('[name="reason"]')).toHaveCount(0);
    await expect(form.locator('[name="key_passphrase"]')).toHaveCount(0);
    await form.locator('[name="username"]').fill('synthetic-user');
    await form.locator('[name="password"]').fill('synthetic-password');
    await expect(form.getByRole('button', { name: 'Add user', exact: true })).toBeDisabled();
    expect(userPosts).toBe(0);
  });
}
