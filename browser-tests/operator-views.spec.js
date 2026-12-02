const { test, expect } = require('@playwright/test');
const AxeBuilder = require('@axe-core/playwright').default;
const { pemMarker } = require('./user-provisioning-helpers');

// The shared mock server can retain older sessions with the same RouterOS ID.
// Keep this visual comparison independent of other tests and the server clock.
const screenshotConnection = {
  id: 1, session_id: '*A1', vpn_user: 'user-two', source_address: '198.51.100.40',
  vpn_address: '198.18.0.48', encoding: 'AES-256-GCM/[user-two-digest]',
  connected_at: Date.parse('2026-11-11T05:35:00Z') / 1000,
  last_seen_at: Date.parse('2026-11-11T05:36:00Z') / 1000,
  disconnected_at: null, rx_bytes: 69988, tx_bytes: 192156,
};
const screenshotSession = {
  id: '*A1', name: 'user-two', source_address: '198.51.100.40',
  vpn_address: '198.18.0.48', encoding: 'AES-256-GCM/[user-two-digest]',
  uptime: '1m', rx_bytes: 69988, tx_bytes: 192156, rx_packets: 700, tx_packets: 1900,
};

const views = [
  { name: 'Dashboard', heading: 'VPN at a glance', target: 'overview' },
  { name: 'VPN Users', heading: 'VPN Users', target: 'vpn-users' },
  { name: 'Connections', heading: 'Connected Devices', target: 'live-sessions' },
];
const accessibilityViews = [
  ...views,
  { name: 'Device Profiles', heading: 'Device Profiles', target: 'profile-security' },
  { name: 'Service Health', heading: 'Service health', target: 'service-health' },
  { name: 'Connection Doctor', heading: 'Connection Doctor', target: 'connection-doctor' },
  { name: 'Policy Templates', heading: 'Policy Templates', target: 'policy-templates' },
  { name: 'Change History', heading: 'Change History', target: 'audit-log' },
  { name: 'Administrator Sessions', heading: 'Administrator sessions', target: 'admin-sessions' },
  { name: 'Setup Planner', heading: 'Installation planner', target: 'setup-planner' },
];
const accessibilityThemes = [
  { name: 'Standard', choice: 'standard', resolved: 'standard' },
  { name: 'Dark', choice: 'dark', resolved: 'dark' },
  { name: 'Light', choice: 'light', resolved: 'light' },
];

async function expectNoSeriousAxeViolations(page, testInfo, stateName) {
  const results = await new AxeBuilder({ page })
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa'])
    .analyze();
  const serious = results.violations
    .filter(({ impact }) => ['critical', 'serious'].includes(impact))
    .flatMap(({ id, impact, nodes }) => nodes.map((node) => ({ id, impact, target: node.target.join(' ') })));
  await testInfo.attach(`axe-${stateName}-serious-findings.json`, {
    body: Buffer.from(JSON.stringify({ state: stateName, findings: serious }, null, 2)),
    contentType: 'application/json',
  });
  expect(serious, `${stateName}: no serious/critical WCAG 2.2 A/AA findings`).toEqual([]);
}

test.beforeEach(async ({ page }, testInfo) => {
  // Freeze browser time and prevent a real-time transport from starting. The
  // mock app supplies deterministic REST fixtures; live-event timing is out of
  // scope for screenshot comparisons and has separate integration coverage.
  // Fix Date while allowing browser timers to keep running; axe and the app's
  // asynchronous UI need timers during its scan and render lifecycle.
  await page.clock.setFixedTime(new Date('2026-10-03T12:00:00.000Z'));
  await page.addInitScript(() => {
    Object.defineProperty(window, 'EventSource', { configurable: true, value: undefined });
  });
  if (/Connections history keeps search|VPN user status filters/.test(testInfo.title)) {
    // These tests inject their own status and stream updates. Suppress only the
    // dashboard's startup and recurring status polls so a real REST response
    // cannot replace the deterministic rows while assertions are running.
    await page.addInitScript(() => {
      const setTimeoutNative = window.setTimeout.bind(window);
      const setIntervalNative = window.setInterval.bind(window);
      window.setTimeout = (handler, delay, ...args) => (
        delay === 1200 ? 0 : setTimeoutNative(handler, delay, ...args)
      );
      window.setInterval = (handler, delay, ...args) => (
        delay === 5000 ? 0 : setIntervalNative(handler, delay, ...args)
      );
    });
  }
  await page.route('**/api/telemetry', (route) => route.fulfill({
    contentType: 'application/json',
    body: JSON.stringify({ transport: 'sse', socketio_enabled: false }),
  }));
  if (testInfo.title === 'Connections renders consistently') {
    await page.route('**/api/status', async (route) => {
      const response = await route.fetch();
      const payload = await response.json();
      // Pin the live-session card as well as connection history. Otherwise a
      // startup/poll response can replace this test's session card with a
      // nondeterministic adapter fixture while the history row stays pinned.
      payload.sessions = [screenshotSession];
      payload.connections = [screenshotConnection];
      await route.fulfill({ response, json: payload });
    });
  }
  await page.goto('/login');
  await page.getByLabel('Login').fill('admin');
  await page.getByLabel('Password').fill('routerpass');
  await page.getByRole('button', { name: 'Connect' }).click();
  await expect(page).toHaveURL(/\/dashboard$/);
  await expect(page.getByRole('heading', { name: 'VPN at a glance' })).toBeVisible();
});

test.afterEach(async ({ page }, testInfo) => {
  if (testInfo.title === 'Connections renders consistently') {
    // Let in-flight status interception finish before Playwright closes the
    // page and disposes its responses; do not hide errors from the handler.
    await page.unrouteAll({ behavior: 'wait' });
  }
});

for (const view of views) {
  test(`${view.name} renders consistently`, async ({ page }) => {
    if (view.target !== 'overview') {
      await page.getByRole('link', { name: view.name, exact: true }).click();
    }

    await expect(page.getByRole('heading', { name: view.heading, exact: true })).toBeVisible();
    await expect(page.locator(`[data-view="${view.target}"]`)).toBeVisible();
    if (view.target === 'vpn-users') {
      const actionMenu = page.locator('.user-card .action-menu').first();
      const bounds = await actionMenu.boundingBox();
      expect(bounds).toBeTruthy();
      expect(bounds.x + bounds.width, 'the user-card action menu remains inside the viewport')
        .toBeLessThanOrEqual(await page.evaluate(() => document.documentElement.clientWidth));
    }
    if (view.target === 'live-sessions') {
      await page.evaluate((connection) => renderConnectionHistory([connection]), screenshotConnection);
      await expect(page.locator('[data-connection-row]')).toHaveCount(1);
    }
    if (view.target === 'overview') {
      const logo = page.getByRole('img', { name: 'OpenVPN', exact: true });
      await expect(logo).toBeVisible();
      const bounds = await logo.boundingBox();
      expect(bounds.x + bounds.width).toBeLessThanOrEqual(await page.evaluate(() => document.documentElement.clientWidth));
    }

    await expect(page).toHaveScreenshot(`${view.target}.png`, {
      fullPage: true,
      style: '#system-status time { visibility: hidden !important; }',
    });
  });
}

test('original dashboard deep-link fragments remain routable without a document reload', async ({ page }) => {
  // These five fragments shipped in the first public dashboard and must keep
  // working for saved bookmarks even as new operator views are added.
  const legacyViews = ['overview', 'vpn-users', 'live-sessions', 'profile-security', 'audit-log'];
  const timeOrigin = await page.evaluate(() => performance.timeOrigin);

  for (const target of legacyViews) {
    await page.evaluate((hash) => { window.location.hash = hash; }, `#${target}`);
    await expect(page.locator(`[data-view="${target}"]`)).toBeVisible();
    await expect(page.locator(`.winbox-sidebar [data-view-target="${target}"]`))
      .toHaveAttribute('aria-current', 'page');
  }

  expect(await page.evaluate(() => performance.timeOrigin)).toBe(timeOrigin);
});

test('Connection Doctor links checks only to allowlisted dashboard views', async ({ page }, testInfo) => {
  const destinations = [
    '#service-health', '#service-health', '#vpn-users', '#live-sessions',
    '#profile-security', '#service-health', '#profile-security',
  ];
  const ids = ['router', 'server', 'account', 'session', 'routes', 'compatibility', 'client-path', 'https://attacker.example'];
  await page.route('**/api/connection-doctor', (route) => route.fulfill({ json: {
    overall: 'warning', freshness_seconds: 1,
    checks: ids.map((id) => ({
      id, status: 'warning', message: '<img src=x onerror=alert(1)>',
      source: 'synthetic source', checked_at: 1791028800, age_seconds: 1,
      freshness: 'fresh', confidence: 'high', next_step: 'Review https://attacker.example safely.',
    })),
  } }));

  await page.getByRole('link', { name: 'Connection Doctor', exact: true }).click();
  await page.getByLabel('OpenVPN username').fill('sample-user');
  await page.getByRole('button', { name: 'Run read-only checks' }).click();

  const cards = page.locator('[data-doctor-results] .doctor-check');
  const destinationLinks = cards.locator('[data-doctor-destination]');
  await expect(cards).toHaveCount(ids.length);
  await expect(destinationLinks).toHaveCount(destinations.length);
  for (let index = 0; index < destinations.length; index += 1) {
    await expect(destinationLinks.nth(index)).toHaveAttribute('href', destinations[index]);
    await expect(destinationLinks.nth(index)).toBeVisible();
  }
  await expect(cards.nth(ids.length - 1).locator('a')).toHaveCount(0);
  await expect(cards.first().locator('img')).toHaveCount(0);
  await expect(cards.first()).toContainText('<img src=x onerror=alert(1)>');
  await expect(page.getByRole('button', { name: 'Run read-only checks' })).toBeEnabled();
  await expectNoSeriousAxeViolations(page, testInfo, 'connection-doctor-destination-links');

  const timeOrigin = await page.evaluate(() => performance.timeOrigin);
  await destinationLinks.nth(2).click();
  await expect(page).toHaveURL(/#vpn-users$/);
  await expect(page.locator('[data-view="vpn-users"]')).toBeVisible();
  expect(await page.evaluate(() => performance.timeOrigin)).toBe(timeOrigin);
});

test('Connections history keeps search and status filters during streamed row updates', async ({ page }) => {
  await page.setViewportSize({ width: 720, height: 600 });
  await page.getByRole('link', { name: 'Connections', exact: true }).click();
  const search = page.getByRole('searchbox', { name: 'Find a connection' });
  const status = page.getByRole('combobox', { name: 'Connection status' });
  const viewport = page.locator('[data-connection-history] .responsive-table');

  await search.fill('sample-user');
  await status.selectOption('ended');
  const initialScroll = await viewport.evaluate((element) => {
    element.scrollLeft = 80;
    return element.scrollLeft;
  });
  expect(initialScroll).toBeGreaterThan(0);

  await page.evaluate(() => {
    window.renderConnectionHistory([
      {
        id: 'ux-active', session_id: 'ux-active', vpn_user: 'sample-user',
        source_address: '192.0.2.10', vpn_address: '10.8.0.10', encoding: 'AES-256-GCM',
        connected_at: 1791028800, last_seen_at: 1791028860, rx_bytes: 100, tx_bytes: 200,
      },
      {
        id: 'ux-ended', session_id: 'ux-ended', vpn_user: 'sample-user',
        source_address: '192.0.2.11', vpn_address: '10.8.0.11', encoding: 'AES-256-GCM',
        connected_at: 1791025200, disconnected_at: 1791027000, last_seen_at: 1791027000,
        rx_bytes: 300, tx_bytes: 400,
      },
    ]);
  });

  const active = page.locator('[data-connection-row][data-router-session-id="ux-active"]');
  const ended = page.locator('[data-connection-row][data-router-session-id="ux-ended"]');
  await expect(active).toHaveClass(/is-filtered-out/);
  await expect(ended).not.toHaveClass(/is-filtered-out/);
  await expect(viewport).toHaveJSProperty('scrollLeft', initialScroll);

  await search.fill('no-such-connection');
  await expect(ended).toHaveClass(/is-filtered-out/);
  await search.fill('sample-user');
  await status.selectOption('active');
  await expect(active).not.toHaveClass(/is-filtered-out/);
  await expect(ended).toHaveClass(/is-filtered-out/);

  const reconciled = await page.evaluate(() => {
    window.reconcileConnectionHistory([]);
    const row = document.querySelector('[data-connection-row][data-router-session-id="ux-active"]');
    return { live: row?.dataset.historyLive, filtered: row?.classList.contains('is-filtered-out') };
  });
  expect(reconciled).toEqual({ live: 'false', filtered: true });

  const savedViewState = await page.evaluate(() => {
    const users = [...document.querySelectorAll('.user-card')].map((card) => ({
      name: card.dataset.userName,
      disabled: card.dataset.userDisabled === 'true',
      comment: card.dataset.userComment,
      email: card.dataset.userEmail,
      controls: { max_sessions: Number(card.dataset.userMaxSessions) || 5 },
    }));
    // Match the real roster-change path that schedules a safe page sync.
    window.updateDashboard({
      users: [...users, { name: 'ux-roster-change' }],
      sessions: [], connections: [], alerts: [],
      telemetry: { state: 'healthy', transport: 'sse' },
    });
    return JSON.parse(sessionStorage.getItem('vpn-dashboard-live-view-state'));
  });
  expect(savedViewState.connectionSearch).toBe('sample-user');
  expect(savedViewState.connectionStatus).toBe('active');
  await expect(page).toHaveURL(/dashboard#live-sessions$/);
  await expect(search).toHaveValue('sample-user');
  await expect(status).toHaveValue('active');
  await expect(viewport).toHaveJSProperty('scrollLeft', initialScroll);
});

test('VPN user status filters track streamed sessions and selection survives automatic sync', async ({ page }, testInfo) => {
  const isMobile = testInfo.project.name === 'mobile-390';
  await page.setViewportSize({ width: isMobile ? 390 : 1200, height: 300 });
  await page.getByRole('link', { name: 'VPN Users', exact: true }).click();
  const firstCard = page.locator('.user-card').first();
  const userName = await firstCard.getAttribute('data-user-name');
  const status = page.locator('[data-bulk-status]');
  await status.selectOption('online');

  await page.evaluate((name) => {
    const session = {
      id: 'ux-live-session', name, encoding: 'AES-256-GCM',
      rx_bytes: 0, tx_bytes: 0, rx_packets: 0, tx_packets: 0,
      vpn_address: '10.8.0.99', source_address: '192.0.2.99', uptime: '00:00:01',
    };
    window.updateLiveSnapshot({ sessions: [session] });
  }, userName);
  await expect(firstCard).not.toHaveClass(/is-filtered-out/);
  await expect(firstCard.locator('[data-connection-status]')).toContainText('Connected');

  await page.evaluate(() => {
    const users = [...document.querySelectorAll('.user-card')].map((card) => ({
      name: card.dataset.userName,
      disabled: card.dataset.userDisabled === 'true',
      comment: card.dataset.userComment,
      email: card.dataset.userEmail,
      controls: { max_sessions: Number(card.dataset.userMaxSessions) || 5 },
    }));
    // This response represents a REST poll that began before the stream update.
    window.updateDashboard({
      users, sessions: [], connections: [], alerts: [],
      telemetry: { state: 'healthy', transport: 'sse' },
    }, 0);
  });
  await expect(firstCard).not.toHaveClass(/is-filtered-out/);
  await expect(firstCard.locator('[data-connection-status]')).toContainText('Connected');

  const selection = firstCard.locator('[data-user-select]');
  await selection.check();
  await expect(page.locator('[data-bulk-selection]')).toHaveText('1 selected');
  await expect(page.locator('[data-bulk-action-controls]')).toBeVisible();

  await page.evaluate(() => window.setActiveSessionsStale(true));
  await expect(firstCard).toHaveAttribute('data-user-connection-stale', 'true');
  await expect(firstCard.locator('[data-connection-status]')).toContainText('Status delayed');
  await expect(firstCard.locator('[data-connection-status]')).toBeDisabled();
  await expect(firstCard).toHaveClass(/is-filtered-out/);
  await expect(selection).toBeChecked();

  await page.evaluate((name) => window.updateLiveSnapshot({
    sessions: [{
      id: 'ux-live-session', name, encoding: 'AES-256-GCM',
      rx_bytes: 0, tx_bytes: 0, rx_packets: 0, tx_packets: 0,
      vpn_address: '10.8.0.99', source_address: '192.0.2.99', uptime: '00:00:02',
    }],
  }), userName);
  await expect(firstCard).not.toHaveClass(/is-filtered-out/);
  await expect(firstCard.locator('[data-connection-status]')).toContainText('Connected');

  await page.evaluate(() => window.updateLiveSnapshot({ sessions: [] }));
  await expect(firstCard).toHaveClass(/is-filtered-out/);
  await expect(page.locator('[data-user-filter-empty]')).toBeVisible();
  await expect(selection).toBeChecked();

  await page.evaluate((name) => window.updateLiveSnapshot({
    sessions: [{
      id: 'ux-live-session', name, encoding: 'AES-256-GCM',
      rx_bytes: 0, tx_bytes: 0, rx_packets: 0, tx_packets: 0,
      vpn_address: '10.8.0.99', source_address: '192.0.2.99', uptime: '00:00:03',
    }],
  }), userName);
  await expect(firstCard).not.toHaveClass(/is-filtered-out/);
  await page.locator('[data-user-search]').fill(userName);
  await status.selectOption('online');
  const scrollBefore = await page.evaluate((mobile) => {
    const content = document.querySelector('.workspace-content');
    if (mobile) {
      window.scrollTo(0, 120);
      return window.scrollY;
    }
    content.scrollTop = content.scrollHeight;
    return content.scrollTop;
  }, isMobile);
  expect(scrollBefore).toBeGreaterThan(0);
  const savedViewState = await page.evaluate(() => {
    const users = [...document.querySelectorAll('.user-card')].map((card) => ({
      name: card.dataset.userName,
      disabled: card.dataset.userDisabled === 'true',
      comment: card.dataset.userComment,
      email: card.dataset.userEmail,
      controls: { max_sessions: Number(card.dataset.userMaxSessions) || 5 },
    }));
    // A roster delta exercises updateDashboard's actual automatic-sync branch.
    window.updateDashboard({
      users: [...users, { name: 'ux-roster-change' }],
      sessions: [], connections: [], alerts: [],
      telemetry: { state: 'healthy', transport: 'sse' },
    });
    return JSON.parse(sessionStorage.getItem('vpn-dashboard-live-view-state'));
  });
  expect(savedViewState.userStatus).toBe('online');
  expect(isMobile ? savedViewState.scrollY : savedViewState.workspaceScrollTop).toBeGreaterThan(100);
  await expect(page).toHaveURL(/dashboard#vpn-users$/);
  await expect(page.locator('[data-user-search]')).toHaveValue(userName);
  await expect(page.locator('[data-bulk-status]')).toHaveValue('online');
  await expect(page.locator('.user-card').first().locator('[data-user-select]')).toBeChecked();
  await expect(page.locator('[data-bulk-selection]')).toHaveText('1 selected');
  await expect(page.locator('[data-bulk-action-controls]')).toBeVisible();
  const scrollAfter = await page.evaluate((mobile) => (
    mobile ? window.scrollY : document.querySelector('.workspace-content').scrollTop
  ), isMobile);
  expect(scrollAfter).toBeGreaterThan(isMobile ? 0 : 100);
});

test('Device Profiles CRL configuration refreshes automatically only while its view is open', async ({ page }) => {
  let requests = 0;
  let available = true;
  await page.route('**/api/certificate-settings', (route) => {
    requests += 1;
    if (!available) {
      return route.fulfill({ status: 502, json: { status: 'unavailable', observed_at: 1791028800 } });
    }
    return route.fulfill({
      status: 200,
      json: {
        status: 'observed', observed_at: 1791028800,
        crl_download: true, crl_use: true, crl_store: 'ram',
        downloaded_ovpn_ca_crl_current: true, router_hosted_ovpn_ca_crl: false,
      },
    });
  });

  const disclosure = page.locator('[data-crl-settings]');
  await expect(disclosure).toBeAttached();
  expect(requests, 'certificate settings stay unloaded on unrelated views').toBe(0);
  await page.getByRole('link', { name: 'Device Profiles', exact: true }).click();
  await expect(page.locator('[data-crl-settings-state]')).toContainText('Observed');
  expect(requests).toBe(1);
  await expect(disclosure).not.toHaveAttribute('open', '');
  await disclosure.locator('summary').click();
  await expect(page.locator('[data-crl-download]')).toHaveText('Enabled');
  await expect(page.locator('[data-crl-use]')).toHaveText('Enabled');
  await expect(page.locator('[data-crl-store]')).toHaveText('RAM (volatile)');
  await expect(page.locator('[data-downloaded-ca-crl]')).toHaveText('Present and current');
  await expect(page.locator('[data-router-hosted-crl]')).toHaveText('Not configured');

  available = false;
  await page.clock.fastForward(30_000);
  await expect(page.locator('[data-crl-settings-state]')).toContainText('Unavailable');
  await expect(page.locator('[data-crl-download]')).toHaveText('Unknown');
  expect(requests).toBe(2);

  await page.getByRole('link', { name: 'Dashboard', exact: true }).click();
  await page.clock.fastForward(30_000);
  expect(requests, 'leaving Device Profiles stops its background refresh').toBe(2);
  await expect(page.locator('#overview')).not.toContainText('RouterOS CRL configuration');
});

test('failed service-health refresh marks cached checks unavailable and stale', async ({ page }, testInfo) => {
  await page.getByRole('link', { name: 'Service Health', exact: true }).click();
  await page.route('**/api/service-health', (route) => route.abort('failed'));
  await page.getByRole('button', { name: 'Refresh checks' }).click();

  await expect(page.locator('[data-service-health-overall]')).toHaveText('Unavailable');
  await expect(page.locator('[data-service-health-checked]'))
    .toHaveText('Latest refresh failed · previous results are stale');
  const checks = page.locator('[data-service-health-list] .service-health-check');
  await expect(checks).not.toHaveCount(0);
  await expect(page.locator('[data-service-health-list] .service-health-check.healthy')).toHaveCount(0);
  await expect(page.locator('[data-service-health-list] .service-health-check.warning')).toHaveCount(0);
  await expect(page.locator('[data-service-health-list] .service-health-check.unavailable'))
    .toHaveCount(await checks.count());
  await expect(checks.first()).toContainText('previous result is stale');
  await expect(page.getByRole('button', { name: 'Refresh checks' })).toBeEnabled();
  await expectNoSeriousAxeViolations(page, testInfo, 'service-health-unavailable');
});

test('observability failure does not invalidate freshly updated service health', async ({ page }) => {
  await page.getByRole('link', { name: 'Service Health', exact: true }).click();
  await page.route('**/api/observability', (route) => route.abort('failed'));
  await page.getByRole('button', { name: 'Refresh checks' }).click();

  await expect(page.locator('[data-service-health-overall]')).not.toHaveText('Unavailable');
  await expect(page.locator('[data-service-health-checked]')).toHaveText(/checks completed just now/);
  await expect(page.getByText('Service health refreshed; deployment observability could not be refreshed.'))
    .toBeVisible();
  await expect(page.getByRole('button', { name: 'Refresh checks' })).toBeEnabled();
});

test('OpenVPN dashboard logo stays within a narrow mobile viewport', async ({ page }) => {
  await page.setViewportSize({ width: 320, height: 740 });
  const logo = page.getByRole('img', { name: 'OpenVPN', exact: true });
  await expect(logo).toBeVisible();
  const layout = await page.evaluate(() => {
    const brand = document.querySelector('#overview .dashboard-heading-brand');
    const image = document.querySelector('#overview .dashboard-openvpn-logo');
    return {
      brandRight: brand.getBoundingClientRect().right,
      imageRight: image.getBoundingClientRect().right,
      viewportWidth: document.documentElement.clientWidth,
      imageLoaded: image.complete && image.naturalWidth > 0,
    };
  });
  expect(layout.imageLoaded).toBe(true);
  expect(layout.brandRight).toBeLessThanOrEqual(layout.viewportWidth);
  expect(layout.imageRight).toBeLessThanOrEqual(layout.viewportWidth);
});

test('Dashboard warning alert state renders consistently', async ({ page }, testInfo) => {
  test.skip(testInfo.project.name !== 'desktop-1440', 'Additional state snapshots are intentionally desktop-only.');
  await page.getByRole('link', { name: 'Dashboard', exact: true }).click();

  // Exercise the same REST-backed renderer used by status refreshes, but invoke
  // it directly with a fixed alert fixture. EventSource remains disabled by
  // beforeEach, and no stream or timing behavior is part of this screenshot.
  const payload = await page.evaluate(async () => {
    const response = await fetch('/api/status');
    return response.json();
  });
  payload.alerts = [{
    id: 9201,
    severity: 'warning',
    title: 'VPN capacity needs review',
    details: 'The configured session limit is close to its current usage.',
    created_at: 1791028800,
    last_seen_at: 1791028800,
    occurrence_count: 1,
  }];
  await page.route('**/api/status', (route) => route.fulfill({ json: payload }));
  await page.evaluate(async () => {
    const response = await fetch('/api/status');
    updateDashboard(await response.json());
  });

  await expect(page.locator('[data-alert-id="9201"]')).toContainText('VPN capacity needs review');
  await expect(page).toHaveScreenshot('dashboard-warning.png', {
    fullPage: true,
    style: '#system-status time { visibility: hidden !important; }',
  });
});

test('VPN Users no-results state renders consistently', async ({ page }, testInfo) => {
  test.skip(testInfo.project.name !== 'desktop-1440', 'Additional state snapshots are intentionally desktop-only.');
  await page.getByRole('link', { name: 'VPN Users', exact: true }).click();
  const search = page.getByRole('searchbox', { name: 'Find VPN user' });
  await search.fill('no-such-user');
  await search.blur();
  await expect(page.locator('[data-user-filter-empty]')).toBeVisible();
  await expect(page.locator('[data-user-filter-empty]')).toContainText('No users match your search');
  await expectNoSeriousAxeViolations(page, testInfo, 'vpn-users-no-results');
  await expect(page).toHaveScreenshot('vpn-users-no-results.png', {
    fullPage: true,
    style: '#system-status time { visibility: hidden !important; }',
  });
});

test('VPN Users add-user dialog renders consistently', async ({ page }, testInfo) => {
  test.skip(testInfo.project.name !== 'desktop-1440', 'Additional state snapshots are intentionally desktop-only.');
  await page.getByRole('link', { name: 'VPN Users', exact: true }).click();
  await page.getByRole('button', { name: 'Add VPN user' }).click();
  const dialog = page.getByRole('dialog', { name: 'Add VPN user' });
  await expect(dialog).toBeVisible();
  await expect(dialog.getByRole('button', { name: 'Add user', exact: true })).toBeVisible();
  await expectNoSeriousAxeViolations(page, testInfo, 'vpn-users-add-dialog');
  await expect(page).toHaveScreenshot('vpn-users-add-dialog.png', {
    fullPage: true,
    style: '#system-status time { visibility: hidden !important; }',
  });
});

test('Connections termination-review prompt renders consistently', async ({ page }, testInfo) => {
  test.skip(testInfo.project.name !== 'desktop-1440', 'Additional state snapshots are intentionally desktop-only.');
  await page.getByRole('link', { name: 'Connections', exact: true }).click();
  await expect(page.locator('.session-card')).toHaveCount(1);
  await page.locator('.session-card [data-terminate]').click();
  await expect(page.locator('#terminate-dialog')).toBeVisible();
  await expectNoSeriousAxeViolations(page, testInfo, 'connections-terminate-dialog');
  await expect(page).toHaveScreenshot('connections-terminate-prompt.png', {
    fullPage: true,
    style: '#system-status time { visibility: hidden !important; }',
  });
});

test('live snapshot resolves a termination warning after the session ends asynchronously', async ({ page }) => {
  await page.getByRole('link', { name: 'Connections', exact: true }).click();
  const card = page.locator('.session-card').first();
  await card.locator('[data-terminate]').click();

  const dialog = page.locator('#terminate-dialog');
  await dialog.getByLabel('Reason for disconnecting').fill('Canary live session acceptance test');
  await dialog.locator('[name="confirmation"]').fill(await dialog.locator('[data-confirm-target]').textContent());
  await dialog.getByRole('button', { name: 'Review impact' }).click();

  await page.route('**/api/sessions/**', async (route) => {
    if (route.request().method() === 'DELETE') {
      await route.fulfill({
        status: 409,
        contentType: 'application/json',
        body: JSON.stringify({
          code: 'routeros.mutation_verification_failed',
          error: 'RouterOS still reports this session as active. Check its current state before retrying.',
          verified: false,
        }),
      });
      return;
    }
    await route.continue();
  });

  await dialog.getByRole('button', { name: 'Terminate session' }).click();
  await expect(dialog.locator('.form-status')).toContainText('RouterOS still reports this session as active');
  await page.evaluate(() => updateLiveSnapshot({ sessions: [] }));

  await expect(dialog).toBeHidden();
  await expect(page.locator('.toast-region')).toContainText('VPN session is no longer active.');
});

test('certificate migration confirmation refreshes its panel without a full page reload', async ({ page }) => {
  const navigations = [];
  page.on('dialog', (dialog) => dialog.accept());
  page.on('framenavigated', (frame) => {
    if (frame === page.mainFrame()) navigations.push(frame.url());
  });

  await page.evaluate(() => {
    document.querySelector('[data-view="overview"]').hidden = true;
    document.querySelector('[data-view="profile-security"]').hidden = false;
    const panel = document.querySelector('.migration-panel');
    panel.dataset.refreshMarker = 'before';
    const button = document.createElement('button');
    button.type = 'button';
    button.dataset.migrationStep = 'imported';
    button.dataset.legacyCertificate = 'test-certificate';
    button.textContent = 'Confirm replacement imported';
    panel.querySelector('tbody').replaceChildren(Object.assign(document.createElement('tr'), {
      innerHTML: '<td>Existing certificate</td><td>Test user</td><td>Replacement pending</td><td></td>',
    }));
    panel.querySelector('tbody td:last-child').append(button);
    window.__unrelatedPageState = { preserved: true };
  });
  const refreshedHtml = await page.content();
  const markedHtml = refreshedHtml.replace('data-refresh-marker="before"', 'data-refresh-marker="after"');

  await page.route('**/api/profile-migrations/test-certificate/steps/imported', (route) => route.fulfill({
    status: 200,
    contentType: 'application/json',
    body: '{}',
  }));
  await page.route('**/dashboard', (route) => {
    if (route.request().resourceType() !== 'fetch') return route.continue();
    return route.fulfill({ status: 200, contentType: 'text/html', body: markedHtml });
  });

  await page.getByRole('button', { name: 'Confirm replacement imported' }).click();

  await expect(page.locator('.migration-panel')).toHaveAttribute('data-refresh-marker', 'after');
  await expect(page.locator('[data-view="profile-security"]')).toBeVisible();
  expect(navigations).toEqual([]);
  expect(await page.evaluate(() => window.__unrelatedPageState)).toEqual({ preserved: true });
});

for (const theme of accessibilityThemes) {
  for (const view of accessibilityViews) {
    test(`${view.name} has no serious WCAG 2.2 A/AA violations in ${theme.name} theme`, async ({ page }, testInfo) => {
      await page.locator('.theme-menu > summary').click();
      await page.locator(`[data-theme-choice="${theme.choice}"]`).click();
      await expect(page.locator('html')).toHaveAttribute('data-theme-resolved', theme.resolved);
      if (view.target !== 'overview') {
        await page.getByRole('link', { name: view.name, exact: true }).click();
      }
      await expect(page.getByRole('heading', { name: view.heading, exact: true })).toBeVisible();

      const results = await new AxeBuilder({ page })
        .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa'])
        .analyze();
      const serious = results.violations
        .filter(({ impact }) => ['critical', 'serious'].includes(impact))
        .flatMap(({ id, impact, nodes }) => nodes.map((node) => ({ id, impact, target: node.target.join(' ') })));
      await testInfo.attach('axe-serious-findings.json', {
        body: Buffer.from(JSON.stringify({ view: view.target, theme: theme.choice, findings: serious }, null, 2)),
        contentType: 'application/json',
      });
      expect(serious, `${view.name}/${theme.name}: no serious/critical WCAG findings (including contrast)`)
        .toEqual([]);
    });
  }
}

test('active alert recurrence is announced without creating duplicate rows', async ({ page }) => {
  await page.route('**/api/status', async (route) => {
    const response = await route.fetch();
    const payload = await response.json();
    payload.alerts = [{
      id: 9001,
      severity: 'critical',
      title: 'Access restriction needs review',
      details: 'RouterOS read-back remains uncertain.',
      created_at: 1791030000,
      last_seen_at: 1791030300,
      occurrence_count: 3,
    }];
    await route.fulfill({ response, body: JSON.stringify(payload) });
  });
  await page.reload();

  const row = page.locator('[data-alert-id="9001"]');
  await expect(row).toHaveCount(1);
  await expect(row).toContainText('Seen 3 times');
  await expect(row.locator('time')).toHaveAttribute('aria-label', /last seen.*first seen/i);
});

test('bulk destructive rationale stays hidden until needed and invalidates a stale review', async ({ page }) => {
  await page.getByRole('link', { name: 'VPN Users', exact: true }).click();
  await page.locator('[data-user-select]').first().check();
  const reasonContainer = page.locator('[data-bulk-reason-input]');
  const reason = page.locator('[data-bulk-reason]');
  const preview = page.locator('[data-bulk-preview]');
  await expect(reasonContainer).toBeHidden();
  await page.locator('[data-bulk-action]').selectOption('suspend');
  await expect(reasonContainer).toBeVisible();
  await expect(preview).toBeDisabled();
  await reason.fill('Quarterly VPN access review');
  await expect(preview).toBeEnabled();
  await reason.fill('');
  await expect(preview).toBeDisabled();
  await expect(page.locator('[data-bulk-review]')).toBeHidden();
});

test('account deletion loads impact first and binds the exact target before enabling Delete', async ({ page }) => {
  let previewCount = 0;
  let deleteBody = null;
  let targetUsername = '';
  await page.route('**/api/users/*/delete/preview', async (route) => {
    if (route.request().method() !== 'POST') return route.continue();
    previewCount += 1;
    await route.fulfill({ json: {
      username: targetUsername,
      active_sessions: 2,
      managed_devices: 3,
      review_token: 'synthetic-delete-review',
    } });
  });
  await page.route('**/api/users/*', async (route) => {
    if (route.request().method() !== 'DELETE') return route.continue();
    deleteBody = route.request().postDataJSON();
    await route.fulfill({
      status: 200,
      contentType: 'application/json',
      body: JSON.stringify({ verified: true }),
    });
  });
  await page.getByRole('link', { name: 'VPN Users', exact: true }).click();
  const firstUser = page.locator('.user-card').first();
  targetUsername = await firstUser.getAttribute('data-user-name');
  await firstUser.locator('[data-delete]').click();
  const dialog = page.locator('#delete-dialog');
  await expect(dialog.locator('.form-status')).toContainText('2 active connection(s)');
  await expect(dialog.locator('.form-status')).toContainText('3 managed certificate(s)');
  const username = await dialog.locator('[data-delete-user]').textContent();
  await expect(dialog.locator('[name="workflow"]')).toHaveValue('simple');
  await expect(dialog.locator('[name="confirmation"]')).toHaveValue(username.trim());
  await expect(dialog.locator('[name="confirmation"]')).toBeHidden();
  await expect(dialog.locator('[name="reason"]')).toHaveCount(0);
  await expect(dialog.getByRole('button', { name: 'Delete user', exact: true })).toHaveCount(1);
  await expect(dialog.getByRole('button', { name: 'Delete user', exact: true })).toBeEnabled();
  expect(previewCount).toBe(1);
  await dialog.getByRole('button', { name: 'Delete user', exact: true }).click();
  await expect(dialog).toBeHidden();
  expect(deleteBody).toEqual({
    workflow: 'simple',
    confirmation: username.trim(),
    review_token: 'synthetic-delete-review',
  });
});

for (const [label, contentType, body] of [
  ['HTML intermediary', 'text/html', '<!doctype html><title>Proxy failure</title>'],
  ['JSON without verified read-back', 'application/json', '{"ok":true}'],
]) {
  test(`delete ${label} response stays unverified and is not replayed`, async ({ page }) => {
    let targetUsername = '';
    let deleteCount = 0;
    await page.route('**/api/users/*/delete/preview', (route) => route.fulfill({ json: {
      username: targetUsername,
      active_sessions: 0,
      managed_devices: 0,
      review_token: 'synthetic-delete-review',
    } }));
    await page.route('**/api/users/*', async (route) => {
      if (route.request().method() !== 'DELETE') return route.continue();
      deleteCount += 1;
      await route.fulfill({ status: 200, headers: { 'content-type': contentType }, body });
    });

    await page.getByRole('link', { name: 'VPN Users', exact: true }).click();
    const firstUser = page.locator('.user-card').first();
    targetUsername = await firstUser.getAttribute('data-user-name');
    await firstUser.locator('[data-delete]').click();
    const dialog = page.locator('#delete-dialog');
    await expect(dialog.getByRole('button', { name: 'Delete user', exact: true })).toBeEnabled();
    await dialog.getByRole('button', { name: 'Delete user', exact: true }).click();

    await expect(dialog.locator('.form-status')).toContainText('Deletion could not be verified');
    await expect(dialog).toBeVisible();
    await expect(page.getByText('VPN user deleted.', { exact: true })).toHaveCount(0);
    await expect(dialog.locator('[name="review_token"]')).toHaveValue('');
    await expect(dialog.getByRole('button', { name: 'Delete user', exact: true })).toBeDisabled();
    await dialog.locator('#delete-form').evaluate((form) => form.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true })));
    expect(deleteCount).toBe(1);
  });
}

test('individual suspension requires and binds a reason before enabling apply', async ({ page }) => {
  await page.getByRole('link', { name: 'VPN Users', exact: true }).click();
  const firstUser = page.locator('.user-card').first();
  await firstUser.locator('.action-menu summary').click();
  await firstUser.locator('[data-suspend]').click();
  const dialog = page.locator('#suspend-dialog');
  const reason = dialog.getByLabel('Reason for suspending access');
  const review = dialog.getByRole('button', { name: 'Review impact' });
  const apply = dialog.getByRole('button', { name: 'Suspend and disconnect' });
  await expect(apply).toBeDisabled();
  await reason.fill('Security review is pending');
  await review.click();
  await expect(dialog.locator('[data-suspend-impact]')).toContainText('Reason: Security review is pending');
  await dialog.locator('[name="confirmation"]').fill(await dialog.locator('[data-suspend-user]').textContent());
  await expect(apply).toBeEnabled();
  await reason.fill('Different reason after review');
  await expect(apply).toBeDisabled();
});

test('new device profile uses the simple optional-device flow and downloads .ovpn directly', async ({ page }) => {
  const previewBodies = [];
  const issueBodies = [];
  const profile = [
    'client', '<ca>synthetic-ca-certificate</ca>', '<cert>synthetic-client-certificate</cert>',
    `<key>${pemMarker('BEGIN', 'RSA PRIVATE KEY')}\nSYNTHETIC_UNENCRYPTED_KEY\n${pemMarker('END', 'RSA PRIVATE KEY')}</key>`,
  ].join('\n');
  await page.route('**/api/users/*/profiles/preview', async (route) => {
    if (route.request().method() !== 'POST') return route.continue();
    previewBodies.push(route.request().postDataJSON());
    await route.fulfill({ json: { review_token: 'synthetic-profile-review' } });
  });
  await page.route('**/api/users/*/profiles', async (route) => {
    if (route.request().method() !== 'POST') return route.continue();
    issueBodies.push(route.request().postDataJSON());
    await route.fulfill({
      status: 201,
      headers: {
        'content-type': 'application/x-openvpn-profile',
        'content-disposition': 'attachment; filename="work-tablet.ovpn"',
      },
      body: profile,
    });
  });
  await page.getByRole('link', { name: 'VPN Users', exact: true }).click();
  const firstUser = page.locator('.user-card').first();
  const userId = await firstUser.getAttribute('data-user-id');
  await firstUser.locator('[data-download-profile]').click();
  const dialog = page.locator('#profile-dialog');
  await expect(dialog.locator('[name="workflow"]')).toHaveValue('simple');
  await expect(dialog.locator('[name="delivery"]')).toHaveValue('ovpn');
  const device = dialog.getByLabel('Device name');
  await expect(device).not.toHaveAttribute('required', '');
  await expect(dialog.locator('[name="reason"]')).toHaveCount(0);
  await expect(dialog.locator('[name="key_passphrase"]')).toHaveCount(0);
  await device.fill('Work tablet');
  const downloadWaiter = page.waitForEvent('download');
  await dialog.getByRole('button', { name: 'Download profile', exact: true }).click();
  const download = await downloadWaiter;
  expect(download.suggestedFilename()).toBe('work-tablet.ovpn');
  await expect(dialog).toBeHidden();
  expect(previewBodies).toEqual([{
    workflow: 'simple',
    delivery: 'ovpn',
    legacy_certificate: '',
    device_name: 'Work tablet',
  }]);
  expect(issueBodies).toEqual([{
    ...previewBodies[0],
    review_token: 'synthetic-profile-review',
  }]);
  expect(issueBodies[0]).not.toHaveProperty('user_id');
  expect(userId).toBeTruthy();
});

test('profile and delete actions are directly available on each VPN user card', async ({ page }) => {
  await page.getByRole('link', { name: 'VPN Users', exact: true }).click();
  const firstUser = page.locator('.user-card').first();
  await expect(firstUser.locator('.user-core-actions [data-download-profile]')).toHaveText('Download profile');
  await expect(firstUser.locator('.user-core-actions [data-delete]')).toHaveText('Delete user');
  await firstUser.locator('[data-download-profile]').click();
  const dialog = page.locator('#profile-dialog');
  await expect(dialog.locator('[data-profile-title]')).toHaveText('Download profile');
  await expect(dialog.locator('[data-profile-description]')).toContainText('ready-to-import OpenVPN file');
  await expect(dialog.locator('[name="delivery"]')).toHaveValue('ovpn');
  await expect(dialog.getByRole('button', { name: 'Download profile', exact: true })).toHaveCount(1);
});

test('staged certificate renewal keeps the old identity active while downloading a simple profile', async ({ page }) => {
  await page.getByRole('link', { name: 'Device Profiles', exact: true }).click();
  const firstUser = page.locator('.user-card').first();
  const userId = await firstUser.getAttribute('data-user-id');
  const userName = await firstUser.getAttribute('data-user-name');
  expect(userId).toBeTruthy();
  expect(userName).toBeTruthy();

  // The local mock fixture has no expiring certificate. Add the same delegated
  // action contract emitted by the server-rendered certificate inventory so
  // this browser test can exercise the renewal dialog without touching RouterOS.
  await page.evaluate(({ id, name }) => {
    const trigger = document.createElement('button');
    trigger.type = 'button';
    trigger.textContent = 'Renew certificate';
    trigger.dataset.migrateProfile = '';
    trigger.dataset.userId = id;
    trigger.dataset.userName = name;
    trigger.dataset.legacyCertificate = 'managed-expiring-test-device';
    trigger.dataset.legacyDevice = 'Test device';
    trigger.dataset.replacementType = 'renewal';
    document.querySelector('[data-view="profile-security"]').append(trigger);
  }, { id: userId, name: userName });

  const previewRequests = [];
  const profileMutations = [];
  await page.route('**/api/users/*/profiles/preview', async (route) => {
    if (route.request().method() !== 'POST') return route.continue();
    previewRequests.push(route.request().postDataJSON());
    await route.fulfill({ json: { review_token: 'synthetic-renewal-review' } });
  });
  await page.route('**/api/users/*/profiles', async (route) => {
    if (route.request().method() !== 'POST') return route.continue();
    profileMutations.push(route.request().postDataJSON());
    await route.fulfill({
      status: 201,
      headers: {
        'content-type': 'application/x-openvpn-profile',
        'content-disposition': 'attachment; filename="renewed-device.ovpn"',
      },
      body: [
        'client', '<ca>synthetic-ca</ca>', '<cert>synthetic-cert</cert>',
        `<key>${pemMarker('BEGIN', 'RSA PRIVATE KEY')}\nSYNTHETIC_UNENCRYPTED_KEY\n${pemMarker('END', 'RSA PRIVATE KEY')}</key>`,
      ].join('\n'),
    });
  });

  await page.getByRole('button', { name: 'Renew certificate', exact: true }).click();
  const dialog = page.locator('#profile-dialog');
  await expect(dialog.locator('[data-profile-title]')).toHaveText('Renew device certificate');
  await expect(dialog.locator('[data-profile-description]')).toContainText('does not revoke the existing certificate');
  await expect(dialog.locator('[data-migration-note]')).toContainText('No connection will be interrupted');

  await expect(dialog.getByLabel('Device name')).toHaveValue('Test device replacement');
  await expect(dialog.locator('[name="reason"]')).toHaveCount(0);
  await expect(dialog.locator('[name="key_passphrase"]')).toHaveCount(0);
  await dialog.getByLabel('Device name').fill('Test device replacement');
  const downloadWaiter = page.waitForEvent('download');
  await dialog.getByRole('button', { name: 'Download profile', exact: true }).click();
  const download = await downloadWaiter;
  expect(download.suggestedFilename()).toBe('renewed-device.ovpn');
  await expect(dialog).toBeHidden();
  expect(previewRequests).toEqual([{
    workflow: 'simple',
    delivery: 'ovpn',
    legacy_certificate: 'managed-expiring-test-device',
    device_name: 'Test device replacement',
  }]);
  expect(profileMutations).toEqual([{
    ...previewRequests[0],
    review_token: 'synthetic-renewal-review',
  }]);
});

test('certificate revocation stays disabled until target confirmation and fresh review', async ({ page }) => {
  await page.getByRole('link', { name: 'Device Profiles', exact: true }).click();
  await page.evaluate(() => {
    const trigger = document.createElement('button');
    trigger.type = 'button';
    trigger.textContent = 'Revoke device';
    trigger.dataset.deviceRevoke = '';
    trigger.dataset.deviceId = 'synthetic-retirement-device';
    trigger.dataset.deviceName = 'Test laptop';
    document.querySelector('[data-view="profile-security"]').append(trigger);
  });

  const previewRequests = [];
  const revokeRequests = [];
  page.on('request', (request) => {
    if (request.method() !== 'POST') return;
    if (request.url().endsWith('/revoke/preview')) previewRequests.push(request);
    else if (request.url().endsWith('/revoke')) revokeRequests.push(request);
  });
  await page.route('**/api/devices/synthetic-retirement-device/revoke/preview', async (route) => {
    await route.fulfill({ json: {
      device: 'Test laptop',
      vpn_user: 'synthetic-user',
      certificate: 'synthetic-certificate',
      active_sessions_for_user: 0,
      active_sessions_scope: 'RouterOS snapshot',
      effect: 'New connections using this certificate will be rejected when CRL enforcement applies.',
      review_token: `synthetic-review-${previewRequests.length + 1}`,
    } });
  });

  await page.getByRole('button', { name: 'Revoke device', exact: true }).click();
  const dialog = page.locator('#revoke-device-dialog');
  const reason = dialog.getByLabel('Reason for revocation');
  const confirmation = dialog.getByLabel('Type Test laptop to confirm');
  const review = dialog.getByRole('button', { name: 'Review impact' });
  const apply = dialog.getByRole('button', { name: 'Revoke certificate' });

  await expect(apply).toBeDisabled();
  await reason.fill('Replacement profile verified on the test device');
  await confirmation.fill('Wrong target');
  await expect(apply).toBeDisabled();
  await confirmation.fill('Test laptop');
  await expect(apply).toBeDisabled();

  await review.click();
  await expect(dialog.locator('[data-revoke-preview-text]')).toContainText('certificate synthetic-certificate is active on RouterOS');
  await expect(apply).toBeEnabled();
  await expect.poll(() => previewRequests.length).toBe(1);
  expect(revokeRequests).toHaveLength(0);

  await confirmation.fill('Wrong target');
  await expect(apply).toBeDisabled();
  await expect(dialog.locator('[data-revoke-summary]')).toBeHidden();
  await expect(review).toBeVisible();
  expect(revokeRequests).toHaveLength(0);

  await page.getByRole('button', { name: 'Cancel' }).click();
  await expect(dialog).toBeHidden();
  expect(revokeRequests).toHaveLength(0);
});

async function tabTo(page, locator) {
  for (let attempt = 0; attempt < 30; attempt += 1) {
    if (await locator.evaluate((element) => element === document.activeElement)) return;
    await page.keyboard.press('Tab');
  }
  throw new Error('Could not reach the requested control using Tab');
}

test('keyboard-only navigation activates Dashboard, VPN Users, and Connections', async ({ page }) => {
  // Use a consistent narrow-desktop layout so every navigation link remains
  // in the same keyboard tab sequence across the configured browser projects.
  await page.setViewportSize({ width: 720, height: 500 });
  const navigation = [
    { name: 'Dashboard', target: 'overview', heading: 'VPN at a glance' },
    { name: 'Connections', target: 'live-sessions', heading: 'Connected Devices' },
    { name: 'VPN Users', target: 'vpn-users', heading: 'VPN Users' },
  ];

  for (const view of navigation) {
    const link = page.getByRole('link', { name: view.name, exact: true });
    await tabTo(page, link);
    await expect(link).toBeFocused();
    const focusStyle = await link.evaluate((element) => {
      const style = getComputedStyle(element);
      return {
        outlineStyle: style.outlineStyle,
        outlineWidth: Number.parseFloat(style.outlineWidth),
        outlineOffset: Number.parseFloat(style.outlineOffset),
      };
    });
    expect(focusStyle.outlineStyle, `${view.name}: keyboard focus has a visible outline`).toBe('solid');
    expect(focusStyle.outlineWidth, `${view.name}: focus outline is at least 2 CSS pixels`).toBeGreaterThanOrEqual(2);
    expect(focusStyle.outlineOffset, `${view.name}: focus ring is offset from the control`).toBeGreaterThan(0);
    await page.keyboard.press('Enter');
    await expect(page.locator(`[data-view="${view.target}"]`)).toBeVisible();
    await expect(link).toHaveAttribute('aria-current', 'page');
    await expect(page.getByRole('heading', { name: view.heading, exact: true })).toBeVisible();
    if (view.target === 'vpn-users') {
      await expect(page.getByRole('button', { name: 'Add VPN user' })).toBeVisible();
    }
  }
});

test('720 CSS-pixel reflow keeps all operator views reachable', async ({ page }) => {
  // 720 CSS px is a 200%-zoom-equivalent reflow approximation for a 1440px
  // desktop layout. It does not emulate actual browser zoom.
  await page.setViewportSize({ width: 720, height: 500 });
  await expect(page.getByRole('link', { name: 'VPN Users', exact: true })).toBeVisible();
  for (const view of accessibilityViews) {
    if (view.target !== 'overview') {
      await page.getByRole('link', { name: view.name, exact: true }).click();
    }
    await expect(page.locator(`[data-view="${view.target}"]`)).toBeVisible();
    await expect(page.getByRole('heading', { name: view.heading, exact: true })).toBeVisible();
    if (view.target === 'vpn-users') {
      await expect(page.getByRole('button', { name: 'Add VPN user' })).toBeVisible();
    }
    const pageWidth = await page.evaluate(() => document.documentElement.scrollWidth);
    expect(pageWidth, `${view.name}: document must not overflow the 720px viewport`).toBeLessThanOrEqual(720);
  }
  const navigationCanScroll = await page.locator('.winbox-sidebar').evaluate((element) => {
    const before = element.scrollLeft;
    element.scrollLeft = 0;
    const maxScroll = element.scrollWidth - element.clientWidth;
    element.scrollLeft = maxScroll;
    const moved = maxScroll > 0 && element.scrollLeft > 0;
    element.scrollLeft = before;
    return moved;
  });
  expect(navigationCanScroll, 'primary navigation remains horizontally scrollable').toBe(true);
});

test('574 CSS-pixel zoom-equivalent viewport keeps the header within the page', async ({ page }) => {
  // A 1148px desktop viewport at 200% browser zoom is approximately 574 CSS px.
  // This complements the narrower 539px guard and does not emulate browser zoom.
  await page.setViewportSize({ width: 574, height: 700 });

  const headerGeometry = await page.locator('.winbox-menubar').evaluate((header) => {
    const signOut = header.querySelector('.top-logout button');
    return {
      clientWidth: header.clientWidth,
      scrollWidth: header.scrollWidth,
      signOutRight: signOut.getBoundingClientRect().right,
      viewportWidth: window.innerWidth,
    };
  });
  expect(headerGeometry.scrollWidth, 'header contents must not overflow horizontally')
    .toBeLessThanOrEqual(headerGeometry.clientWidth);
  expect(headerGeometry.signOutRight, 'sign-out control must remain fully in the viewport')
    .toBeLessThanOrEqual(headerGeometry.viewportWidth);

  const pageWidth = await page.evaluate(() => document.documentElement.scrollWidth);
  expect(pageWidth, 'the document must not overflow at the tested viewport').toBeLessThanOrEqual(574);
});

test('539 CSS-pixel 200% zoom-equivalent viewport keeps sign-out label readable', async ({ page }) => {
  // A 1078px desktop viewport at 200% browser zoom has roughly this CSS width.
  // This checks the responsive layout equivalent, not the browser zoom setting.
  await page.setViewportSize({ width: 539, height: 700 });
  const signOutButton = page.getByRole('button', { name: 'Sign out', exact: true });
  await expect(signOutButton).toBeVisible();

  const buttonGeometry = await page.locator('.top-logout button').evaluate((button) => ({
    clientWidth: button.clientWidth,
    scrollWidth: button.scrollWidth,
    labelVisible: getComputedStyle(button.querySelector('span')).display !== 'none',
  }));
  expect(buttonGeometry.labelVisible, 'the sign-out label remains present at this width').toBe(true);
  expect(buttonGeometry.scrollWidth, 'the sign-out label must not be clipped by flex shrink')
    .toBeLessThanOrEqual(buttonGeometry.clientWidth);

  const pageWidth = await page.evaluate(() => document.documentElement.scrollWidth);
  expect(pageWidth, 'the page must not overflow the zoom-equivalent viewport').toBeLessThanOrEqual(539);
});

test('shared Sign out stays visible and keyboard reachable on every operator view at 539 CSS px', async ({ page }) => {
  // A 1078px desktop at 200% browser zoom is approximately 539 CSS px. This
  // tests the responsive equivalent, not actual browser zoom.
  await page.setViewportSize({ width: 539, height: 700 });
  const signOutButton = page.getByRole('button', { name: 'Sign out', exact: true });

  for (const view of accessibilityViews) {
    if (view.target !== 'overview') {
      await page.getByRole('link', { name: view.name, exact: true }).click();
    }

    await expect(page.locator(`[data-view="${view.target}"]`)).toBeVisible();
    await expect(page.getByRole('heading', { name: view.heading, exact: true })).toBeVisible();
    await expect(signOutButton, `${view.name}: shared Sign out control stays visible`).toBeVisible();

    // Anchor at the first control in the shared header; reach Sign out through
    // the normal Tab sequence without activating it.
    await page.locator('.mikrotik-wordmark').focus();
    await tabTo(page, signOutButton);
    await expect(signOutButton, `${view.name}: Sign out is reachable by keyboard`).toBeFocused();
    const focusVisible = await signOutButton.evaluate((button) => button.matches(':focus-visible'));
    expect(focusVisible, `${view.name}: keyboard focus is indicated`).toBe(true);

    const bounds = await signOutButton.evaluate((button) => ({
      left: button.getBoundingClientRect().left,
      right: button.getBoundingClientRect().right,
      viewportWidth: window.innerWidth,
    }));
    expect(bounds.left, `${view.name}: Sign out is not clipped off the left edge`).toBeGreaterThanOrEqual(0);
    expect(bounds.right, `${view.name}: Sign out remains inside the viewport`).toBeLessThanOrEqual(bounds.viewportWidth);
  }
});

test('dashboard metric context wraps instead of truncating at 200%-zoom width', async ({ page }) => {
  // A 1080px desktop at 200% zoom is approximately 540 CSS px. This viewport
  // approximation supplements, but does not replace, a real browser-zoom check.
  await page.setViewportSize({ width: 540, height: 700 });
  const context = page.locator('#overview .metric span').filter({ hasText: 'Internet and home network protected' });
  await expect(context).toBeVisible();
  const layout = await context.evaluate((element) => {
    const style = getComputedStyle(element);
    return {
      whiteSpace: style.whiteSpace,
      textOverflow: style.textOverflow,
      lineClamp: style.webkitLineClamp,
      width: element.clientWidth,
      scrollWidth: element.scrollWidth,
    };
  });
  expect(layout.whiteSpace, 'essential metric context can wrap').toBe('normal');
  expect(layout.textOverflow, 'essential metric context is not ellipsized').toBe('clip');
  expect(layout.lineClamp, 'metric context remains compact').toBe('2');
  expect(layout.width, 'metric context has a rendered width').toBeGreaterThan(0);
  expect(layout.scrollWidth, 'metric context does not overflow its box').toBeLessThanOrEqual(layout.width);
  const pageWidth = await page.evaluate(() => document.documentElement.scrollWidth);
  expect(pageWidth, 'the page must not overflow at the zoom-equivalent viewport').toBeLessThanOrEqual(540);
});

test('forced-colors mode keeps Dashboard navigation and keyboard focus visible', async ({ page }) => {
  await page.emulateMedia({ forcedColors: 'active' });
  await expect.poll(() => page.evaluate(() => window.matchMedia('(forced-colors: active)').matches))
    .toBe(true);

  await page.keyboard.press('Tab');
  const focused = page.locator(':focus-visible');
  await expect(focused).toBeVisible();
  await expect.poll(() => focused.evaluate((element) => getComputedStyle(element).outlineStyle))
    .toBe('solid');
  await expect(page.getByRole('heading', { name: 'VPN at a glance' })).toBeVisible();
  await expect(page.getByRole('link', { name: 'VPN Users', exact: true })).toBeVisible();
  await expect(page.getByRole('button', { name: 'Add VPN user' })).toBeVisible();
});

test('light theme has no serious WCAG 2.2 A/AA violations', async ({ page }, testInfo) => {
  await page.locator('.theme-menu > summary').click();
  await page.getByRole('button', { name: /Light Bright workspace/ }).click();
  await expect(page.locator('html')).toHaveAttribute('data-theme-resolved', 'light');
  await expect(page.locator('[data-theme-choice="light"]')).toHaveAttribute('aria-pressed', 'true');

  const results = await new AxeBuilder({ page })
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa'])
    .analyze();
  const serious = results.violations
    .filter(({ impact }) => ['critical', 'serious'].includes(impact))
    .flatMap(({ id, impact, nodes }) => nodes.map((node) => ({ id, impact, target: node.target.join(' ') })));
  await testInfo.attach('axe-light-theme-serious-findings.json', {
    body: Buffer.from(JSON.stringify({ theme: 'light', findings: serious }, null, 2)),
    contentType: 'application/json',
  });
  expect(
    serious.filter(({ id }) => id === 'color-contrast'),
    'light-theme contrast findings are not suppressed by the existing baseline',
  ).toEqual([]);
  expect(serious, 'light theme must not add serious/critical WCAG findings').toEqual([]);
});

test('add-user dialog has accessible controls, stays keyboard-modal, validates, and cancels safely', async ({ page }) => {
  await page.getByRole('link', { name: 'VPN Users', exact: true }).click();
  const openButton = page.locator('[data-view="vpn-users"] [data-open-add]');
  await openButton.click();

  const dialog = page.getByRole('dialog', { name: 'Add VPN user' });
  await expect(dialog).toBeVisible();
  const username = dialog.getByRole('textbox', { name: 'VPN username', exact: true });
  const password = dialog.locator('[name="password"]');
  const optionalDetails = dialog.locator('details.optional-user-details');
  const email = dialog.getByLabel('Owner email');
  const submit = dialog.getByRole('button', { name: 'Add user', exact: true });
  await expect(username).toBeVisible();
  await expect(username).toHaveAttribute('required', '');
  await expect(password).toHaveAttribute('required', '');
  await expect(email).toBeHidden();
  await expect(dialog.locator('[name="reason"]')).toHaveCount(0);
  await expect(dialog.locator('[name="key_passphrase"]')).toHaveCount(0);
  await expect(submit).toBeVisible();
  await expect(dialog.locator('[name="workflow"]')).toHaveValue('simple');
  await expect(dialog.locator('[name="delivery"]')).toHaveValue('ovpn');
  await expect.poll(() => dialog.evaluate((element) => element.contains(document.activeElement)))
    .toBe(true);

  await page.keyboard.press('Tab');
  await expect.poll(() => dialog.evaluate((element) => element.contains(document.activeElement)))
    .toBe(true);

  await username.fill('accessibility-test');
  await password.fill('synthetic-password');
  await optionalDetails.locator('summary').click();
  await expect(email).toBeVisible();
  await email.fill('not-an-email');
  await submit.click();
  await expect.poll(() => email.evaluate((element) => element.validity.typeMismatch)).toBe(true);
  await expect.poll(() => email.evaluate((element) => element.matches(':invalid'))).toBe(true);
  await expect(dialog).toBeVisible();

  await page.keyboard.press('Escape');
  await expect(dialog).not.toBeVisible();
  await expect(openButton).toBeFocused();

  await openButton.click();
  await expect(dialog).toBeVisible();
  await dialog.getByRole('button', { name: 'Cancel' }).focus();
  await page.keyboard.press('Enter');
  await expect(dialog).not.toBeVisible();
  await expect(openButton).toBeFocused();
});

test('reduced-motion preference suppresses dialog animation and smooth scrolling', async ({ page }) => {
  await page.emulateMedia({ reducedMotion: 'reduce' });
  await page.getByRole('link', { name: 'VPN Users', exact: true }).click();
  await page.getByRole('button', { name: 'Add VPN user' }).click();

  const dialog = page.getByRole('dialog', { name: 'Add VPN user' });
  await expect(dialog).toBeVisible();
  const motion = await dialog.evaluate((element) => {
    const milliseconds = (value) => value.split(',').map((part) => {
      const duration = Number.parseFloat(part);
      return part.trim().endsWith('ms') ? duration : duration * 1000;
    });
    const dialogStyle = getComputedStyle(element);
    const controlStyle = getComputedStyle(element.querySelector('input'));
    return {
      reducedMotionMatches: matchMedia('(prefers-reduced-motion: reduce)').matches,
      scrollBehavior: getComputedStyle(document.documentElement).scrollBehavior,
      transitionDurations: [...milliseconds(dialogStyle.transitionDuration), ...milliseconds(controlStyle.transitionDuration)],
      animationDurations: [...milliseconds(dialogStyle.animationDuration), ...milliseconds(controlStyle.animationDuration)],
    };
  });

  expect(motion.reducedMotionMatches).toBe(true);
  expect(motion.scrollBehavior).toBe('auto');
  expect(motion.transitionDurations.every((duration) => duration <= 0.01)).toBe(true);
  expect(motion.animationDurations.every((duration) => duration <= 0.01)).toBe(true);
});

test('diagnostic ZIP can be previewed and downloaded only on explicit keyboard activation', async ({ page }) => {
  await page.getByRole('link', { name: 'Change History', exact: true }).click();
  const preview = page.getByText('Preview what the ZIP contains', { exact: true });
  await expect(preview).toBeVisible();
  const disclosure = page.locator('.diagnostic-export-preview');
  await expect(disclosure).not.toHaveAttribute('open', '');

  let downloads = 0;
  page.on('download', () => { downloads += 1; });
  await preview.focus();
  await page.keyboard.press('Enter');
  await expect(disclosure).toHaveAttribute('open', '');
  await expect(page.getByText(/fixed description; it does not inspect RouterOS/)).toBeVisible();
  await expect(page.getByText(/RouterOS credentials or tokens/)).toBeVisible();
  await expect(page.getByText(/Raw RouterOS configuration or records, logs, event payloads/)).toBeVisible();
  expect(downloads, 'opening the preview must not start a download').toBe(0);

  const downloadLink = page.getByRole('link', { name: 'Download redacted diagnostic ZIP' });
  await downloadLink.focus();
  const [download] = await Promise.all([
    page.waitForEvent('download'),
    page.keyboard.press('Enter'),
  ]);
  expect(download.suggestedFilename()).toBe('vpn-diagnostic-bundle.zip');
  expect(downloads, 'one download starts after explicit keyboard activation').toBe(1);

  const accessibility = await new AxeBuilder({ page })
    .include('.diagnostic-export-panel')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa'])
    .analyze();
  expect(accessibility.violations.filter(({ impact }) => ['critical', 'serious'].includes(impact)))
    .toEqual([]);
});

test('operations timeline filters bounded observations and labels its coverage', async ({ page }) => {
  const frozenObservability = await page.evaluate(async () => {
    const response = await fetch('/api/observability');
    return response.json();
  });
  const occurredAt = Math.floor(Date.now() / 1000);
  frozenObservability.operations_timeline.events = [
    {
      id: 'audit:focus-target', occurred_at: occurredAt, age_seconds: 2,
      source: 'Dashboard audit', type: 'change', actor: 'operator', target: 'admin',
      outcome: 'success', severity: 'info', summary: 'Role assigned',
      relationship_summary: '', related_events: [],
    },
    {
      id: 'integration:focus-source', occurred_at: occurredAt - 1, age_seconds: 3,
      source: 'Redis delivery', type: 'integration', actor: '', target: '',
      outcome: 'delivered', severity: 'info', summary: 'Event delivered',
      relationship_summary: '', related_events: [
        { event_id: 'audit:focus-target', relation: 'delivery-status' },
      ],
    },
    {
      id: 'integration:focus-pending', occurred_at: occurredAt - 2, age_seconds: 4,
      source: 'Redis delivery', type: 'integration', actor: '', target: '',
      outcome: 'pending', severity: 'warning', summary: 'Event pending delivery',
      relationship_summary: '', related_events: [],
    },
    {
      id: 'integration:focus-dead-lettered', occurred_at: occurredAt - 3, age_seconds: 5,
      source: 'Redis delivery', type: 'integration', actor: '', target: '',
      outcome: 'dead-lettered', severity: 'failed', summary: 'Event needs operator review',
      relationship_summary: '', related_events: [],
    },
    {
      id: 'health:focus-filter', occurred_at: occurredAt - 4, age_seconds: 6,
      source: 'Service health', type: 'health', actor: '', target: '',
      outcome: 'success', severity: 'info', summary: 'Router is healthy',
      relationship_summary: '', related_events: [],
    },
  ];
  await page.route('**/api/observability', (route) => route.fulfill({ json: frozenObservability }));
  await page.evaluate(() => {
    Object.defineProperty(document, 'hidden', { configurable: true, value: true });
    document.dispatchEvent(new Event('visibilitychange'));
  });
  await page.getByRole('link', { name: 'Change History', exact: true }).click();
  await page.evaluate((observability) => renderObservability({ observability }), frozenObservability);
  const panel = page.locator('.operations-timeline-panel');
  await expect(panel.getByText('Operations timeline', { exact: true })).toBeVisible();
  await expect(panel.locator('.history-coverage-note')).toContainText('gaps are possible');
  const relatedLink = panel.locator('[data-operation-row][data-operation-type="integration"] [data-operation-related-link]').first();
  await expect(relatedLink).toBeVisible();
  const relatedLabel = await relatedLink.getAttribute('aria-label');
  const relatedHref = await relatedLink.getAttribute('href');
  const relatedRowIdentity = await relatedLink.locator('xpath=ancestor::tr').evaluate((row) => ({
    type: row.dataset.operationType,
    created: row.dataset.operationCreated,
  }));
  expect(relatedHref).toMatch(/^#operation-event-\d+$/);
  await relatedLink.focus();
  await page.evaluate(async ({ snapshot, rowIdentity }) => {
    const observability = structuredClone(snapshot);
    observability.operations_timeline.events[0].age_seconds += 1;
    const sourceEvent = observability.operations_timeline.events.find((event) =>
      event.type === rowIdentity.type && String(Number(event.occurred_at) || 0) === rowIdentity.created
    );
    if (sourceEvent) sourceEvent.summary = `${sourceEvent.summary} updated`;
    renderObservability({ observability });
  }, { snapshot: frozenObservability, rowIdentity: relatedRowIdentity });
  const refreshedRelatedLink = panel.getByRole('link', { name: relatedLabel, exact: true }).first();
  await expect(refreshedRelatedLink).toBeFocused();
  const refreshedHref = await refreshedRelatedLink.getAttribute('href');
  const refreshedRow = panel.locator(refreshedHref);
  await refreshedRelatedLink.press('Enter');
  await expect(refreshedRow).toBeFocused();
  await expect(refreshedRow).toBeInViewport();

  await page.evaluate((snapshot) => {
    const observability = structuredClone(snapshot);
    observability.operations_timeline.events[0].age_seconds += 1;
    renderObservability({ observability });
  }, frozenObservability);
  await expect(panel.locator(refreshedHref)).toBeFocused();

  await expect(panel).not.toContainText('192.0.2.8');

  const type = panel.getByLabel('Filter timeline by event type');
  await type.selectOption('health');
  const visibleRows = panel.locator('[data-operation-row]:visible');
  await expect(visibleRows.first()).toBeVisible();
  await expect.poll(() => visibleRows.evaluateAll((rows) => rows.every((row) => row.dataset.operationType === 'health')))
    .toBe(true);
  await type.selectOption('integration');
  await expect(visibleRows).toHaveCount(3);
  await expect.poll(() => visibleRows.evaluateAll((rows) => rows.every((row) => row.dataset.operationType === 'integration')))
    .toBe(true);
  const outcome = panel.getByLabel('Filter timeline by outcome');
  for (const expectedOutcome of ['delivered', 'pending', 'dead-lettered']) {
    await outcome.selectOption(expectedOutcome);
    await expect(visibleRows).toHaveCount(1);
    await expect(visibleRows.first()).toHaveAttribute('data-operation-outcome', expectedOutcome);
  }
  await outcome.selectOption('all');
  await type.selectOption('all');
  await panel.getByLabel('Search operations timeline').fill('');

  const dateWindow = await panel.locator('[data-operation-row]').evaluateAll((rows) => {
    const dayFor = (timestamp) => {
      const date = new Date(Number(timestamp) * 1000);
      return [date.getFullYear(), String(date.getMonth() + 1).padStart(2, '0'), String(date.getDate()).padStart(2, '0')].join('-');
    };
    const dates = rows.map((row) => dayFor(row.dataset.operationCreated));
    return { selectedDay: dates[0] };
  });
  await page.locator('[data-history-from]').fill(dateWindow.selectedDay);
  await page.locator('[data-history-to]').fill(dateWindow.selectedDay);
  await expect.poll(() => panel.locator('[data-operation-row]').evaluateAll((rows) => {
    const dayFor = (timestamp) => {
      const date = new Date(Number(timestamp) * 1000);
      return [date.getFullYear(), String(date.getMonth() + 1).padStart(2, '0'), String(date.getDate()).padStart(2, '0')].join('-');
    };
    const from = document.querySelector('[data-history-from]').value;
    const to = document.querySelector('[data-history-to]').value;
    const matching = rows.filter((row) => dayFor(row.dataset.operationCreated) >= from && dayFor(row.dataset.operationCreated) <= to);
    const visible = rows.filter((row) => !row.classList.contains('is-filtered-out'));
    return matching.length > 0
      && visible.length === matching.length
      && visible.every((row) => dayFor(row.dataset.operationCreated) === from);
  })).toBe(true);

  await page.locator('[data-history-from]').fill('2100-01-01');
  await page.locator('[data-history-to]').fill('2100-01-01');
  await expect(panel.locator('[data-operation-row]:visible')).toHaveCount(0);
  await page.locator('[data-history-from]').fill('');
  await page.locator('[data-history-to]').fill('');

  await panel.getByLabel('Search operations timeline').fill('no-such-event');
  await expect(panel.locator('[data-operation-count]')).toContainText('0 shown');

  const report = await page.evaluate(async () => {
    const response = await fetch('/api/operations-timeline.json?from=2000-01-01&to=2100-01-01');
    return {
      ok: response.ok,
      disposition: response.headers.get('content-disposition'),
      body: await response.json(),
    };
  });
  expect(report.ok).toBeTruthy();
  expect(report.disposition).toContain('vpn-operations-timeline.json');
  const body = report.body;
  expect(body.coverage.complete).toBe(false);
  expect(body.events.every((event) => !('details' in event))).toBe(true);

  const accessibility = await new AxeBuilder({ page })
    .include('.operations-timeline-panel')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa'])
    .analyze();
  expect(accessibility.violations.filter(({ impact }) => ['critical', 'serious'].includes(impact)))
    .toEqual([]);
});
