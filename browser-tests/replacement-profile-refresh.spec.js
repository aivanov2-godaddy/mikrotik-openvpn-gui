const { test, expect } = require('@playwright/test');
const {
  readSyntheticDownload,
  signInAsAdmin,
  pemMarker,
  syntheticProfileEnvelope,
} = require('./user-provisioning-helpers');

// Test inputs and the downloaded .ovpn response are synthetic. Do not retain
// traces, screenshots, or videos that could capture the profile form or bytes.
test.use({ screenshot: 'off', trace: 'off', video: 'off' });

test.beforeEach(async ({ page }) => signInAsAdmin(page));

test('replacement profile downloads through the simple flow and refreshes without recreating the live stream', async ({ page }) => {
  await page.getByRole('link', { name: 'Device Profiles', exact: true }).click();
  const firstUser = page.locator('.user-card').first();
  const userId = await firstUser.getAttribute('data-user-id');
  const userName = await firstUser.getAttribute('data-user-name');
  expect(userId).toBeTruthy();
  expect(userName).toBeTruthy();

  // The local fixture has no expiring certificate. Add a synthetic action with
  // the same delegated attributes used by a certificate-replacement record.
  await page.evaluate(({ id, name }) => {
    const trigger = document.createElement('button');
    trigger.type = 'button';
    trigger.textContent = 'Replace profile';
    trigger.dataset.migrateProfile = '';
    trigger.dataset.userId = id;
    trigger.dataset.userName = name;
    trigger.dataset.legacyCertificate = 'synthetic-legacy-certificate';
    trigger.dataset.legacyDevice = 'Synthetic device';
    document.querySelector('[data-view="profile-security"]').append(trigger);
  }, { id: userId, name: userName });

  const navigations = [];
  page.on('framenavigated', (frame) => {
    if (frame === page.mainFrame()) navigations.push(frame.url());
  });
  await page.evaluate(() => {
    class MockEventSource extends EventTarget {
      constructor(url, options) {
        super();
        this.url = url;
        this.withCredentials = options?.withCredentials;
        this.closed = false;
        this.readyState = 1;
        window.__mockEventSources.push(this);
      }

      emit(type, data) {
        const event = new Event(type);
        Object.defineProperty(event, 'data', { value: data });
        this.dispatchEvent(event);
      }

      close() {
        this.closed = true;
        this.readyState = 2;
      }
    }

    window.__mockEventSources = [];
    window.EventSource = MockEventSource;
    window.connectRealtime();
    window.__mockEventSource = window.__mockEventSources[0];
    document.querySelector('.migration-panel').dataset.refreshMarker = 'before';
    window.__unrelatedPageState = { preserved: true };
  });

  expect(await page.evaluate(() => ({
    count: window.__mockEventSources.length,
    open: !window.__mockEventSource.closed,
    url: window.__mockEventSource.url,
  }))).toEqual({ count: 1, open: true, url: '/api/events' });

  const refreshedHtml = await page.evaluate(() => {
    const refreshedDocument = document.cloneNode(true);
    const panel = refreshedDocument.querySelector('.migration-panel');
    panel.dataset.refreshMarker = 'after';
    const row = refreshedDocument.createElement('tr');
    [
      'Synthetic legacy certificate',
      'Synthetic owner',
      'Replacement issued; import pending',
      'Import and test before retirement',
    ].forEach((value) => {
      const cell = refreshedDocument.createElement('td');
      cell.textContent = value;
      row.append(cell);
    });
    panel.querySelector('tbody').replaceChildren(row);
    return `<!doctype html>${refreshedDocument.documentElement.outerHTML}`;
  });

  const previewRequests = [];
  let issueRequests = 0;
  await page.route('**/api/users/*/profiles/preview', async (route) => {
    if (route.request().method() !== 'POST') return route.continue();
    previewRequests.push(route.request().postDataJSON());
    await route.fulfill({
      status: 200,
      contentType: 'application/json',
      body: JSON.stringify({ review_token: 'synthetic-replacement-review' }),
    });
  });
  await page.route('**/api/users/*/profiles', async (route) => {
    if (route.request().method() !== 'POST') return route.continue();
    issueRequests += 1;
    await route.fulfill({
      status: 201,
      headers: {
        'content-type': 'application/x-openvpn-profile',
        'content-disposition': 'attachment; filename="synthetic-replacement.ovpn"',
      },
      body: syntheticProfileEnvelope,
    });
  });
  let panelRefreshRequests = 0;
  await page.route('**/dashboard', async (route) => {
    if (route.request().resourceType() !== 'fetch') return route.continue();
    panelRefreshRequests += 1;
    await route.fulfill({ status: 200, contentType: 'text/html', body: refreshedHtml });
  });

  await page.getByRole('button', { name: 'Replace profile', exact: true }).click();
  const dialog = page.locator('#profile-dialog');
  await expect(dialog).toBeVisible();
  await expect(dialog.locator('[name="workflow"]')).toHaveValue('simple');
  await expect(dialog.locator('[name="delivery"]')).toHaveValue('ovpn');
  await expect(dialog.locator('[name="reason"]')).toHaveCount(0);
  await expect(dialog.locator('[name="key_passphrase"]')).toHaveCount(0);
  const deviceName = dialog.locator('[name="device_name"]');
  await deviceName.fill('Synthetic replacement device');

  const downloadWaiter = page.waitForEvent('download');
  await dialog.getByRole('button', { name: 'Download profile', exact: true }).click();
  const download = await downloadWaiter;
  expect(download.suggestedFilename()).toBe('synthetic-replacement.ovpn');
  expect((await readSyntheticDownload(download)).toString('utf8')).toContain(pemMarker('BEGIN', 'RSA PRIVATE KEY'));

  await expect(page.locator('.migration-panel')).toHaveAttribute('data-refresh-marker', 'after');
  await expect(page.locator('.migration-table tbody')).toContainText('Replacement issued; import pending');
  await expect(dialog).not.toBeVisible();
  await expect(page.locator('[data-view="profile-security"]')).toBeVisible();
  expect(previewRequests).toEqual([{
    workflow: 'simple',
    delivery: 'ovpn',
    legacy_certificate: 'synthetic-legacy-certificate',
    device_name: 'Synthetic replacement device',
  }]);
  expect(issueRequests).toBe(1);
  expect(panelRefreshRequests).toBe(1);
  expect(navigations).toEqual([]);
  expect(await page.evaluate(() => window.__unrelatedPageState)).toEqual({ preserved: true });

  await page.evaluate(() => {
    window.__mockEventSource.emit('status', JSON.stringify({
      sessions: [{
        id: 'synthetic-live-session',
        name: 'synthetic-live-user',
        uptime: '1m',
        source_address: '192.0.2.20',
        vpn_address: '10.8.0.20',
        encoding: 'AES-256-GCM',
        rx_bytes: 1024,
        tx_bytes: 2048,
        rx_packets: 10,
        tx_packets: 20,
      }],
    }));
  });
  await expect(page.locator('[data-active-session-list]')).toContainText('synthetic-live-user');
  await expect(page.locator('[data-live-indicator]').first()).toContainText('Live · SSE');
  expect(await page.evaluate(() => ({
    count: window.__mockEventSources.length,
    sameSource: window.__mockEventSource === window.__mockEventSources[0],
    open: !window.__mockEventSource.closed,
  }))).toEqual({ count: 1, sameSource: true, open: true });
  expect(navigations).toEqual([]);
});
