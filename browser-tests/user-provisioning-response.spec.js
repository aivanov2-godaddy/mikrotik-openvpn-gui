const { test, expect } = require('@playwright/test');
const {
  fillSimpleAddUser,
  openAddUserDialog,
  openFirstUserProfileDialog,
  pemMarker,
  readSyntheticDownload,
  signInAsAdmin,
  syntheticProfileEnvelope,
} = require('./user-provisioning-helpers');

// Test inputs and downloaded bytes are synthetic. Disable persisted browser
// artifacts so a failure cannot retain form contents or profile material.
test.use({ screenshot: 'off', trace: 'off', video: 'off' });

test.beforeEach(async ({ page }) => signInAsAdmin(page));

function fulfillProfile(route, filename = 'synthetic-user.ovpn', body = syntheticProfileEnvelope) {
  return route.fulfill({
    status: 201,
    headers: {
      'content-type': 'application/x-openvpn-profile',
      'content-disposition': `attachment; filename="${filename}"`,
    },
    body,
  });
}

async function installSuccessfulPreview(page, previews = []) {
  await page.route('**/api/users/preview', async (route) => {
    if (route.request().method() !== 'POST') return route.continue();
    previews.push(route.request().postDataJSON());
    await route.fulfill({
      status: 200,
      contentType: 'application/json',
      body: JSON.stringify({ review_token: 'synthetic-one-use-review' }),
    });
  });
}

test('Add user sends frozen simple values through preview and create, then downloads a plaintext .ovpn profile', async ({ page }) => {
  const previews = [];
  const creates = [];
  await installSuccessfulPreview(page, previews);
  await page.route('**/api/users', async (route) => {
    if (route.request().method() !== 'POST') return route.continue();
    creates.push(route.request().postDataJSON());
    await fulfillProfile(route, 'simple-add-user.ovpn');
  });

  const dialog = await openAddUserDialog(page);
  await expect(dialog).toBeVisible();
  const form = dialog.locator('#add-form');
  await expect(form.locator('[name="workflow"]')).toHaveValue('simple');
  await expect(form.locator('[name="delivery"]')).toHaveValue('ovpn');
  await expect(form.locator('[name="username"]')).toHaveAttribute('required', '');
  await expect(form.locator('[name="password"]')).toHaveAttribute('required', '');
  await expect(form.locator('[name="email"]')).toBeHidden();
  await expect(form.locator('[name="device_name"]')).toBeHidden();
  await expect(form.locator('[name="comment"]')).toBeHidden();
  await expect(form.locator('[name="reason"]')).toHaveCount(0);
  await expect(form.locator('[name="key_passphrase"]')).toHaveCount(0);
  await fillSimpleAddUser(dialog, 'simple-add-user');

  const downloadWaiter = page.waitForEvent('download');
  await dialog.getByRole('button', { name: 'Add user', exact: true }).click();
  const download = await downloadWaiter;
  expect(download.suggestedFilename()).toBe('simple-add-user.ovpn');
  const downloadedProfile = (await readSyntheticDownload(download)).toString('utf8');
  expect(downloadedProfile).toContain('<ca>');
  expect(downloadedProfile).toContain('<cert>');
  expect(downloadedProfile).toContain('<key>');
  expect(downloadedProfile).toContain(pemMarker('BEGIN', 'RSA PRIVATE KEY'));
  expect(downloadedProfile).not.toMatch(/ENCRYPTED PRIVATE KEY|Proc-Type:\s*4,ENCRYPTED|DEK-Info:/);
  await expect(dialog).not.toBeVisible();

  expect(previews).toHaveLength(1);
  expect(creates).toHaveLength(1);
  expect(previews[0]).toEqual({
    workflow: 'simple',
    delivery: 'ovpn',
    username: 'simple-add-user',
    email: 'synthetic@example.test',
    device_name: 'Browser test device',
    comment: 'Synthetic browser regression',
  });
  expect(previews[0]).not.toHaveProperty('password');
  expect(creates[0]).toEqual({
    ...previews[0],
    password: 'synthetic-vpn-password',
    review_token: 'synthetic-one-use-review',
  });
});

test('Add user does not write if the submitted values change after preview', async ({ page }) => {
  let releasePreview;
  let notifyPreviewStarted;
  const previewStarted = new Promise((resolve) => { notifyPreviewStarted = resolve; });
  const previewGate = new Promise((resolve) => { releasePreview = resolve; });
  let createCount = 0;
  await page.route('**/api/users/preview', async (route) => {
    if (route.request().method() !== 'POST') return route.continue();
    notifyPreviewStarted();
    await previewGate;
    await route.fulfill({
      status: 200,
      contentType: 'application/json',
      body: JSON.stringify({ review_token: 'synthetic-one-use-review' }),
    });
  });
  await page.route('**/api/users', async (route) => {
    if (route.request().method() === 'POST') createCount += 1;
    await route.continue();
  });

  const dialog = await openAddUserDialog(page);
  await fillSimpleAddUser(dialog, 'changed-add-user');
  await dialog.getByRole('button', { name: 'Add user', exact: true }).click();
  await previewStarted;
  await page.locator('#add-form [name="username"]').evaluate((input) => { input.value = 'changed-after-preview'; });
  releasePreview();

  await expect(dialog.locator('.form-status')).toContainText('details changed');
  expect(createCount).toBe(0);
  await expect(dialog).toBeVisible();
});

const invalidCreateResponses = [
  ['malformed JSON', 'application/json', '{'],
  ['HTML intermediary page', 'text/html', '<!doctype html><title>Proxy failure</title><p>Temporary page</p>'],
  ['encrypted private key', 'application/x-openvpn-profile', [
    'client', '<ca>synthetic-ca</ca>', '<cert>synthetic-cert</cert>', '<key>',
    pemMarker('BEGIN', 'RSA PRIVATE KEY'), 'Proc-Type: 4,ENCRYPTED', 'DEK-Info: AES-256-CBC,synthetic',
    'synthetic-encrypted-key-material', pemMarker('END', 'RSA PRIVATE KEY'), '</key>',
  ].join('\n')],
  ['truncated profile', 'application/x-openvpn-profile', [
    'client', '<ca>synthetic-ca</ca>', '<cert>synthetic-cert</cert>', '<key>',
    pemMarker('BEGIN', 'RSA PRIVATE KEY'), 'synthetic-truncated-key-material',
  ].join('\n')],
];

for (const [label, contentType, body] of invalidCreateResponses) {
  test(`${label} create response is ambiguous and never replayed`, async ({ page }) => {
    let createCount = 0;
    await installSuccessfulPreview(page);
    await page.route('**/api/users', async (route) => {
      if (route.request().method() !== 'POST') return route.continue();
      createCount += 1;
      await route.fulfill({ status: 200, headers: { 'content-type': contentType }, body });
    });

    const dialog = await openAddUserDialog(page);
    await fillSimpleAddUser(dialog, 'ambiguous-add-user', { optional: false });
    await dialog.getByRole('button', { name: 'Add user', exact: true }).click();
    await expect(dialog.locator('.form-status')).toContainText('RouterOS may already contain the account');
    await expect(dialog.getByRole('button', { name: 'Add user', exact: true })).toBeDisabled();
    await expect(dialog).toBeVisible();

    // Exercise the handler guard directly as well as the disabled visible button.
    await dialog.locator('#add-form').evaluate((form) => form.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true })));
    expect(createCount).toBe(1);
  });
}

for (const [label, contentType, body] of invalidCreateResponses) {
  test(`${label} profile response is ambiguous and never reissued`, async ({ page }) => {
    let issueCount = 0;
    await page.route('**/api/users/*/profiles/preview', (route) => route.fulfill({
      status: 200,
      contentType: 'application/json',
      body: JSON.stringify({ review_token: 'synthetic-profile-review' }),
    }));
    await page.route('**/api/users/*/profiles', async (route) => {
      if (route.request().method() !== 'POST') return route.continue();
      issueCount += 1;
      await route.fulfill({ status: 200, headers: { 'content-type': contentType }, body });
    });

    const { dialog } = await openFirstUserProfileDialog(page);
    await dialog.locator('[name="device_name"]').fill('Synthetic test device');
    await dialog.getByRole('button', { name: 'Download profile', exact: true }).click();
    await expect(dialog.locator('.form-status')).toContainText('RouterOS may already contain the account');
    await expect(dialog.getByRole('button', { name: 'Download profile', exact: true })).toBeDisabled();
    await dialog.locator('#profile-form').evaluate((form) => form.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true })));
    expect(issueCount).toBe(1);
  });
}

test('lost profile-issue response is not replayed', async ({ page }) => {
  let issueCount = 0;
  await page.route('**/api/users/*/profiles/preview', (route) => route.fulfill({
    status: 200,
    contentType: 'application/json',
    body: JSON.stringify({ review_token: 'synthetic-profile-review' }),
  }));
  await page.route('**/api/users/*/profiles', async (route) => {
    if (route.request().method() !== 'POST') return route.continue();
    issueCount += 1;
    await route.abort('connectionreset');
  });

  const { dialog } = await openFirstUserProfileDialog(page);
  await dialog.getByRole('button', { name: 'Download profile', exact: true }).click();
  await expect(dialog.locator('.form-status')).toContainText('RouterOS may already contain the account');
  await dialog.locator('#profile-form').evaluate((form) => form.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true })));
  expect(issueCount).toBe(1);
});

test('lost create response is not replayed', async ({ page }) => {
  let createCount = 0;
  await installSuccessfulPreview(page);
  await page.route('**/api/users', async (route) => {
    if (route.request().method() !== 'POST') return route.continue();
    createCount += 1;
    await route.abort('connectionreset');
  });

  const dialog = await openAddUserDialog(page);
  await fillSimpleAddUser(dialog, 'lost-response-user', { optional: false });
  await dialog.getByRole('button', { name: 'Add user', exact: true }).click();
  await expect(dialog.locator('.form-status')).toContainText('RouterOS may already contain the account');
  await dialog.locator('#add-form').evaluate((form) => form.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true })));
  expect(createCount).toBe(1);
});

test('preview refusal does not create an account', async ({ page }) => {
  let createCount = 0;
  await page.route('**/api/users/preview', (route) => route.fulfill({
    status: 401,
    contentType: 'application/json',
    body: JSON.stringify({ error: 'Your session expired. Please sign in again.' }),
  }));
  await page.route('**/api/users', async (route) => {
    if (route.request().method() === 'POST') createCount += 1;
    await route.continue();
  });
  const dialog = await openAddUserDialog(page);
  await fillSimpleAddUser(dialog, 'preview-refusal-user', { optional: false });
  await dialog.getByRole('button', { name: 'Add user', exact: true }).click();
  await expect(dialog.locator('.form-status')).toContainText('Your session expired');
  await expect(dialog.getByRole('button', { name: 'Add user', exact: true })).toBeEnabled();
  expect(createCount).toBe(0);
});
