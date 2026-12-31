import fs from 'node:fs/promises';
import { chromium } from 'playwright';

const base = process.env.BASE_URL || 'http://127.0.0.1:18183';
const artifacts = process.env.ARTIFACT_DIR;
const setupToken = process.env.KAYA_SETUP_TOKEN;
const patchmonFixtureUrl = process.env.PATCHMON_FIXTURE_URL;
const patchmonFixtureApiKey = process.env.PATCHMON_FIXTURE_API_KEY || 'patchmon_ae_fixture';
const patchmonFixtureApiSecret = process.env.PATCHMON_FIXTURE_API_SECRET || 'synthetic-fixture-secret';
const patchmonFixtureScope = process.env.PATCHMON_FIXTURE_SCOPE || '';
const patchmonFixtureCa = process.env.PATCHMON_FIXTURE_CA || '';
const password = 'Phase1A-browser-password-012345';
if (!artifacts || !setupToken || !patchmonFixtureUrl) throw new Error('ARTIFACT_DIR, KAYA_SETUP_TOKEN and PATCHMON_FIXTURE_URL are required');
await fs.mkdir(artifacts, { recursive: true });

const results = [];
const settingsPath = '/system/site-administration/security-centre';
const evidence = { console: [], pageErrors: [], http: [] };
const browser = await chromium.launch({ headless: true });
const contexts = new Set();

function check(condition, message) { if (!condition) throw new Error(message); }
async function newPage(viewport) {
  const context = await browser.newContext({ viewport });
  contexts.add(context);
  const page = await context.newPage();
  page.on('console', message => { if (message.type() === 'error') evidence.console.push(message.text()); });
  page.on('pageerror', error => evidence.pageErrors.push(String(error)));
  page.on('response', response => { if (response.url().startsWith(base)) evidence.http.push({ status: response.status(), path: new URL(response.url()).pathname }); });
  return page;
}
async function shot(page, name) { await page.screenshot({ path: `${artifacts}/${name}.png`, fullPage: true }); }
async function noOverflow(page, label) {
  const layout = await page.evaluate(() => ({ width: innerWidth, scrollWidth: document.documentElement.scrollWidth, bodyWidth: document.body.scrollWidth }));
  check(layout.scrollWidth <= layout.width + 1 && layout.bodyWidth <= layout.width + 1, `${label}: overflow ${JSON.stringify(layout)}`);
}
async function run(name, fn) {
  const started = Date.now();
  try { await fn(); results.push({ name, status: 'PASS', ms: Date.now() - started }); }
  catch (error) { results.push({ name, status: 'FAIL', error: String(error), ms: Date.now() - started }); }
}
async function submit(page, button) {
  await Promise.all([page.waitForNavigation({ waitUntil: 'networkidle' }), button.click()]);
}
async function login(page) {
  await page.goto(`${base}/login`, { waitUntil: 'networkidle' });
  await page.getByLabel('Email').fill('phase1a-admin@example.invalid');
  await page.getByLabel('Password', { exact: true }).fill(password);
  await submit(page, page.getByRole('button', { name: 'Sign in' }));
}
async function openMenu(page, key, link) {
  const toggle = page.locator('[data-mobile-nav-toggle]');
  if (await toggle.isVisible() && await toggle.getAttribute('aria-expanded') !== 'true') await toggle.click();
  const menu = page.locator(`[data-sidebar-menu="${key}"]`);
  if (!await menu.evaluate(element => element.open)) await menu.locator('summary').click();
  await menu.getByRole('link', { name: link, exact: true }).click();
  await page.waitForLoadState('networkidle');
}
async function openSettings(page) {
  await openMenu(page, 'system-settings', 'Site Administration');
  const link = page.locator(`a[href="${settingsPath}"]`);
  // The section list is collapsed on small screens; the page itself is what is being checked.
  if (await link.isVisible()) await link.click(); else await page.goto(base + settingsPath);
  await page.waitForLoadState('networkidle');
}
const integration = (page, name) => page.getByRole('article', { name, exact: true });
const nextStep = page => page.locator('[aria-current="step"] strong').innerText();
async function addIntegration(page, key, name, apiKey = patchmonFixtureApiKey) {
  const form = page.locator('#add-integration');
  if (!await form.evaluate(element => element.open)) await form.locator('summary').first().click();
  await form.getByLabel('Integration name').fill(name);
  await form.getByLabel('Integration key').fill(key);
  await form.getByLabel('PatchMon server URL').fill(patchmonFixtureUrl);
  await form.getByLabel('API key').fill(apiKey);
  await form.getByLabel('API secret').fill(patchmonFixtureApiSecret);
  if (patchmonFixtureScope || patchmonFixtureCa) {
    await form.getByText('Advanced connection options').click();
    if (patchmonFixtureScope) await form.getByLabel('Approved private network ranges').fill(patchmonFixtureScope);
    if (patchmonFixtureCa) await form.getByLabel('Custom CA certificate (PEM)').fill(patchmonFixtureCa);
  }
  await submit(page, form.getByRole('button', { name: 'Test connection' }));
}
async function remove(page, name) {
  const item = integration(page, name);
  await item.locator('summary', { hasText: 'Remove' }).click();
  await submit(page, item.getByRole('button', { name: 'Remove integration' }));
  check(!await integration(page, name).count(), `${name} still listed after removal`);
}
async function grantAccess(page) {
  await openSettings(page);
  await page.locator('a[aria-label^="Change access for"]:visible').first().click();
  await page.waitForLoadState('networkidle');
  await page.locator('input[name="module_keys"][value="security_centre"]').check();
  await submit(page, page.getByRole('button', { name: 'Save user' }));
}
async function setTheme(page, theme) {
  if (await page.locator('html').getAttribute('data-kaya-theme') !== theme) await page.locator('[data-theme-toggle]').click();
  check(await page.locator('html').getAttribute('data-kaya-theme') === theme, `${theme} theme did not apply`);
  await page.waitForTimeout(300);
}
async function stat(page, label, expected) {
  const value = await page.locator('.stat').filter({ has: page.getByText(label, { exact: true }) }).first().locator('.stat-value').innerText();
  check(String(parseInt(value, 10)) === expected, `${label}: expected ${expected}, got ${value}`);
}

try {
  const setup = await newPage({ width: 1920, height: 1080 });
  await run('fresh-install-setup', async () => {
    await setup.goto(`${base}/setup`, { waitUntil: 'networkidle' });
    await setup.getByLabel('First name').fill('Phase');
    await setup.getByLabel('Last name').fill('Acceptance');
    await setup.getByLabel('Email').fill('phase1a-admin@example.invalid');
    await setup.getByLabel('Setup token').fill(setupToken);
    await setup.getByLabel('Password', { exact: true }).fill(password);
    await setup.getByLabel('Confirm password').fill(password);
    await submit(setup, setup.getByRole('button', { name: 'Create administrator' }));
    check(setup.url().includes('/login'), `setup ended at ${setup.url()}`);
  });
  await login(setup);
  await run('disabled-module-is-hidden', async () => {
    check(!await setup.locator('[data-sidebar-menu="security-centre"]').count(), 'Security Centre is in the sidebar while disabled');
  });
  await run('unconfigured-settings', async () => {
    await openSettings(setup);
    check(await nextStep(setup) === 'Add an integration', 'checklist should start with adding an integration');
    check(await setup.getByRole('button', { name: 'Activate Security Centre' }).isDisabled(), 'activation should be unavailable');
    check(await setup.getByText('Available once an enabled integration has passed its connection test.').isVisible(), 'no reason shown');
    for (const theme of ['dark', 'light']) { await setTheme(setup, theme); await noOverflow(setup, `settings empty ${theme}`); await shot(setup, `1920-settings-empty-${theme}`); }
  });
  await run('direct-route-and-csrf-authorisation', async () => {
    const anonymous = await browser.newContext();
    for (const path of ['/security-centre', '/security-centre/sync-status', settingsPath]) {
      const response = await anonymous.request.get(base + path, { maxRedirects: 0 });
      check(response.status() === 303, `anonymous ${path} status ${response.status()}`);
    }
    await anonymous.close();
    const csrf = await setup.request.post(base + settingsPath, { form: { csrf_token: 'invalid' }, maxRedirects: 0 });
    check([400, 403, 422].includes(csrf.status()), `CSRF status ${csrf.status()}`);
  });
  await run('credential-bearing-url-redaction', async () => {
    const csrf = await setup.locator('input[name="csrf_token"]').first().inputValue();
    for (const suffix of ['', '/test']) for (const padding of ['', 'x'.repeat(510)]) {
      const response = await setup.request.post(base + settingsPath + suffix, { form: {
        source_key: 'reject', display_name: 'Reject', provider_key: 'patchmon', csrf_token: csrf,
        endpoint_url: 'https://synthetic:never-echo-this@example.invalid/' + padding,
      }, maxRedirects: 0 });
      check(response.status() === 422 && !(await response.text()).includes('never-echo-this'), 'URL rejection or redaction failed');
    }
  });
  await run('invalid-credentials-are-explained-inline', async () => {
    await openSettings(setup);
    await addIntegration(setup, 'invalid-fixture', 'Invalid fixture', 'invalid-fixture-key');
    const item = integration(setup, 'Invalid fixture');
    check(await item.getByRole('alert').innerText() === 'PatchMon credentials are incomplete or invalid.', 'expected credential rejection');
    check(await item.getByRole('switch').isDisabled(), 'polling should be unavailable');
    check(!(await setup.content()).includes(patchmonFixtureApiSecret), 'secret was rendered');
    await shot(setup, '1920-settings-failed-test');
    await remove(setup, 'Invalid fixture');
  });
  await run('add-test-enable-activate-and-grant', async () => {
    await openSettings(setup);
    await addIntegration(setup, 'browser-fixture', 'Browser fixture');
    let item = integration(setup, 'Browser fixture');
    check(await item.getByRole('status').innerText() === 'PatchMon connection validated.', 'no inline success');
    check(await nextStep(setup) === 'Enable the integration', 'checklist did not advance');
    await submit(setup, item.getByRole('button', { name: 'Save and enable' }));
    item = integration(setup, 'Browser fixture');
    check(await item.getByRole('switch').getAttribute('aria-checked') === 'true', 'polling is not on');
    await item.locator('summary', { hasText: 'Replace credentials' }).click();
    for (const label of ['API key', 'API secret']) check(await item.getByLabel(label).inputValue() === '', `${label} was filled in`);
    await submit(setup, setup.getByRole('button', { name: 'Activate Security Centre' }));
    check(await nextStep(setup) === 'Assign module permissions', 'module did not activate');
    await grantAccess(setup);
    await openSettings(setup);
    check(await setup.getByText('6 of 6 complete').isVisible(), 'checklist is not complete');
    for (const theme of ['dark', 'light']) { await setTheme(setup, theme); await noOverflow(setup, `settings ${theme}`); await shot(setup, `1920-settings-configured-${theme}`); }
  });
  await run('background-synchronisation', async () => {
    await openMenu(setup, 'security-centre', 'Overview');
    const button = setup.locator('[data-sync-button]').first();
    // Activation starts the first import by itself, so it may already be running or have finished.
    if (await button.isEnabled()) {
      await submit(setup, button);
      if (setup.url().includes('too_soon')) check(await setup.getByText('less than a minute ago').isVisible(), 'rate limit not explained');
    }
    if (await setup.locator('[data-sync-pill]').isVisible()) {
      check(await button.isDisabled(), 'button should be disabled while active');
      await openMenu(setup, 'security-centre', 'Patch Compliance');
      // A quick import may finish during the page change; then its message is shown instead.
      check(await setup.locator('[data-sync-pill]').isVisible() || await setup.locator('.sc-toast').count(), 'progress missing on another page');
      await setup.locator('.sc-toast').waitFor({ timeout: 60000 });
      check((await setup.locator('.sc-toast').innerText()).includes('Browser fixture synchronised'), 'no success message');
      await submit(setup, setup.locator('[data-toast-refresh]'));
    }
    await openMenu(setup, 'security-centre', 'Overview');
    await stat(setup, 'Outstanding updates', '2');
    await stat(setup, 'Security updates', '1');
  });
  await run('imported-evidence', async () => {
    await openMenu(setup, 'security-centre', 'Patch Compliance');
    await setup.locator('.sc-host-table').getByRole('link', { name: 'Fixture Server' }).click();
    await setup.waitForLoadState('networkidle');
    check(await setup.locator('h1').innerText() === 'Fixture Server', 'host page did not open');
    for (const tab of ['Security updates', 'Installed packages', 'History']) {
      await setup.getByRole('tab', { name: tab }).click();
      await setup.waitForLoadState('networkidle');
      await noOverflow(setup, tab);
      if (tab !== 'History') check(await setup.getByRole('cell', { name: /openssl/ }).count(), `openssl missing from ${tab}`);
    }
    check(!await setup.locator('main').getByRole('button', { name: /install|update|patch/i }).count(), 'a remediation control is present');
  });
  await run('second-integration-pause-remove-disable', async () => {
    await openSettings(setup);
    await addIntegration(setup, 'browser-fixture', 'Duplicate');
    check((await setup.locator('#add-integration').getByRole('alert').innerText()).includes('already uses this key'), 'duplicate key accepted');
    await addIntegration(setup, 'browser-fixture-two', 'Second fixture');
    await submit(setup, integration(setup, 'Second fixture').getByRole('button', { name: 'Save and enable' }));
    await submit(setup, integration(setup, 'Browser fixture').getByRole('switch'));
    check(await integration(setup, 'Browser fixture').getByRole('switch').getAttribute('aria-checked') === 'false', 'polling did not pause');
    await openMenu(setup, 'security-centre', 'Overview');
    check(await setup.getByText('Polling paused').first().isVisible(), 'paused integration not labelled');
    await openSettings(setup);
    await submit(setup, integration(setup, 'Browser fixture').getByRole('switch'));
    await remove(setup, 'Second fixture');
    await submit(setup, setup.getByRole('button', { name: 'Disable Security Centre' }));
    check(!await setup.locator('[data-sidebar-menu="security-centre"]').count(), 'disabled module remained in the sidebar');
    await submit(setup, setup.getByRole('button', { name: 'Activate Security Centre' }));
    check(await setup.locator('[data-sidebar-menu="security-centre"]').count() === 1, 'module did not come back');
  });
  for (const [width, height] of [[1920, 1080], [1280, 800], [390, 844]]) {
    await run(`${width}x${height}-pages`, async () => {
      const page = await newPage({ width, height });
      await login(page);
      const views = [
        ['overview', () => openMenu(page, 'security-centre', 'Overview')],
        ['patch-compliance', () => openMenu(page, 'security-centre', 'Patch Compliance')],
        ['patch-compliance-filtered', async () => { await page.goto(`${base}/security-centre/patch-compliance?patch=attention&sort=-security`); await page.waitForLoadState('networkidle'); }],
        ['host', async () => { await page.locator('a[href^="/security-centre/hosts/"]:visible').first().click(); await page.waitForLoadState('networkidle'); }],
        ['host-security', async () => { await page.getByRole('tab', { name: 'Security updates' }).click(); await page.waitForLoadState('networkidle'); }],
        ['host-installed', async () => { await page.getByRole('tab', { name: 'Installed packages' }).click(); await page.waitForLoadState('networkidle'); }],
        ['host-history', async () => { await page.getByRole('tab', { name: 'History' }).click(); await page.waitForLoadState('networkidle'); }],
        ['settings', () => openSettings(page)],
      ];
      for (const [name, open] of views) {
        await open();
        for (const theme of ['dark', 'light']) {
          await setTheme(page, theme);
          await noOverflow(page, `${name} ${width} ${theme}`);
          await shot(page, `${width}-${name}-${theme}`);
        }
      }
      await page.close();
    });
  }
  await run('browser-errors', async () => {
    check(!evidence.pageErrors.length, evidence.pageErrors.join(' | '));
    // Two pages answer 422 on purpose: the rejected credential and the duplicate key.
    const errors = evidence.http.filter(response => response.status >= 400);
    check(errors.length === 2 && errors.every(response => response.status === 422 && response.path.endsWith('/security-centre/test')), JSON.stringify(errors));
    const unexpected = evidence.console.filter(message => !/favicon|ResizeObserver|422 \(Unprocessable/i.test(message));
    check(!unexpected.length, unexpected.join(' | '));
  });
} finally {
  await fs.writeFile(`${artifacts}/results.json`, JSON.stringify({ results, evidence }, null, 2));
  for (const context of contexts) await context.close();
  await browser.close();
}

for (const result of results) console.log(result.status, result.name, `${result.ms}ms`, result.error || '');
if (results.some(result => result.status === 'FAIL')) process.exitCode = 1;
