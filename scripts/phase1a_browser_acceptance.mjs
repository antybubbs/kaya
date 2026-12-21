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
const rowFor = (page, name) => page.getByRole('row').filter({ has: page.getByRole('cell', { name, exact: true }) });
async function cells(row, expected) {
  const values = (await row.getByRole('cell').allInnerTexts()).map(text => text.trim());
  for (const [index, value] of Object.entries(expected)) {
    if (values[index] !== value) throw new Error(`Expected cell ${index} to equal ${value}, got ${values[index]}`);
  }
}
async function card(page, label, expected) {
  const value = page.locator('.card').filter({ has: page.getByText(label, { exact: true }) }).locator('strong');
  if (await value.innerText() !== expected) throw new Error(`Incorrect ${label}`);
}
async function lifecycle(page, expected) {
  const panel = page.locator('section').filter({ has: page.getByRole('heading', { name: 'Lifecycle' }) });
  if (await panel.locator('strong').innerText() !== expected) throw new Error(`Expected lifecycle ${expected}`);
}
const evidence = { console: [], pageErrors: [], http: [] };
const browser = await chromium.launch({ headless: true });
const contexts = new Set();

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
  if (layout.scrollWidth > layout.width + 1 || layout.bodyWidth > layout.width + 1) throw new Error(`${label}: overflow ${JSON.stringify(layout)}`);
}
async function run(name, fn) {
  const started = Date.now();
  try { await fn(); results.push({ name, status: 'PASS', ms: Date.now() - started }); }
  catch (error) { results.push({ name, status: 'FAIL', error: String(error), ms: Date.now() - started }); }
}
async function login(page) {
  await page.goto(`${base}/login`, { waitUntil: 'networkidle' });
  await page.getByLabel('Email').fill('phase1a-admin@example.invalid');
  await page.getByLabel('Password', { exact: true }).fill(password);
  await page.getByRole('button', { name: 'Sign in' }).click();
  await page.waitForLoadState('networkidle');
}
async function navigateToSiteAdministration(page) {
  await page.goto(`${base}/`, { waitUntil: 'networkidle' });
  await page.locator('[data-sidebar-menu="system-settings"] summary').click();
  await page.getByRole('link', { name: 'Site Administration', exact: true }).click();
  await page.waitForLoadState('networkidle');
}
async function navigateToSecurityCentreConfiguration(page) {
  await navigateToSiteAdministration(page);
  await page.getByRole('link', { name: 'Security Centre', exact: true }).click();
  await page.waitForLoadState('networkidle');
}
async function fillPatchMonSource(page, sourceKey, displayName) {
  await page.getByLabel('Integration key').fill(sourceKey);
  await page.getByLabel('Integration name').fill(displayName);
  await page.getByLabel('PatchMon server URL').fill(patchmonFixtureUrl);
  await page.getByLabel('API key').fill(patchmonFixtureApiKey);
  await page.getByLabel('API secret').fill(patchmonFixtureApiSecret);
  if (patchmonFixtureScope) await page.getByLabel('Approved private network CIDRs').fill(patchmonFixtureScope);
  if (patchmonFixtureCa) await page.getByLabel('Approved private CA PEM').fill(patchmonFixtureCa);
}
async function assignSecurityCentrePermission(page) {
  await page.goto(`${base}/`, { waitUntil: 'networkidle' });
  await page.locator('[data-sidebar-menu="team"] summary').click();
  await page.getByRole('link', { name: 'Users', exact: true }).click();
  await page.waitForLoadState('networkidle');
  const row = page.locator('tr').filter({ hasText: 'phase1a-admin@example.invalid' });
  await row.getByRole('link', { name: 'Edit', exact: true }).click();
  await page.waitForLoadState('networkidle');
  await page.locator('input[name="module_keys"][value="security_centre"]').check();
  await page.getByRole('button', { name: 'Save user' }).click();
  await page.waitForLoadState('networkidle');
}
async function openSecurityCentreOverview(page) {
  const mobileToggle = page.locator('[data-mobile-nav-toggle]');
  if (await mobileToggle.isVisible()) await mobileToggle.click();
  const menu = page.locator('[data-sidebar-menu="security-centre"]');
  await menu.locator('summary').click();
  await menu.getByRole('link', { name: 'Overview', exact: true }).click();
  await page.waitForLoadState('networkidle');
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
    await setup.getByRole('button', { name: 'Create administrator' }).click();
    await setup.waitForLoadState('networkidle');
    if (!setup.url().includes('/login')) throw new Error(`setup ended at ${setup.url()}`);
  });
  await login(setup);
  await run('disabled-module-no-sidebar', async () => {
    await setup.goto(`${base}/`, { waitUntil: 'networkidle' });
    if (await setup.locator('[data-sidebar-menu="security-centre"]').count()) throw new Error('Security Centre sidebar entry visible while disabled');
    if ((await setup.locator('body').innerText()).includes('Security Centre')) throw new Error('Security Centre text visible while disabled');
    await shot(setup, '1920x1080-disabled-dark');
  });
  await run('administrator-configuration-and-draft', async () => {
    await navigateToSecurityCentreConfiguration(setup);
    await lifecycle(setup, 'Disabled');
    await shot(setup, '1920x1080-configuration-disabled-dark');
    await fillPatchMonSource(setup, 'browser-fixture', 'Browser PatchMon fixture');
    await setup.getByRole('button', { name: 'Save source' }).click();
    await setup.waitForLoadState('networkidle');
    await navigateToSecurityCentreConfiguration(setup);
    await cells(rowFor(setup, 'Browser PatchMon fixture'), {1:'patchmon',2:'Pending',3:'Never'});
    await shot(setup, '1920x1080-configuration-draft-dark');
  });
  await run('direct-route-and-csrf-authorisation', async () => {
    const anonymous = await browser.newContext({ viewport: { width: 1280, height: 800 } });
    const anon = await anonymous.request.get(`${base}/security-centre`, { maxRedirects: 0 });
    if (anon.status() !== 303) throw new Error(`anonymous HTML status ${anon.status()}`);
    const api = await anonymous.request.get(`${base}/api/security-centre`, { maxRedirects: 0 });
    if (api.status() !== 404) throw new Error(`unexpected API status ${api.status()}`);
    await anonymous.close();
    const csrf = await setup.request.post(`${base}/system/site-administration/security-centre`, { form: { provider_key: '', source_key: '', display_name: '', csrf_token: 'invalid' }, maxRedirects: 0 });
    if (![400, 403, 422].includes(csrf.status())) throw new Error(`CSRF status ${csrf.status()}`);
  });
  await run('credential-bearing-url-redaction', async () => {
    const csrf = await setup.locator('input[name="csrf_token"]').first().inputValue();
    for (const suffix of ['', '/test']) {
      for (const padding of ['', 'x'.repeat(510)]) {
        const response = await setup.request.post(setup.url() + suffix, {form:{
          source_key:'reject', display_name:'Reject', provider_key:'patchmon', csrf_token:csrf,
          endpoint_url:'https://synthetic:never-echo-this@example.invalid/' + padding
        }, maxRedirects:0});
        if (response.status() !== 422 || (await response.text()).includes('never-echo-this')) throw new Error('URL rejection or redaction failed');
      }
    }
  });
  await run('failed-connection-and-invalid-credentials', async () => {
    await navigateToSecurityCentreConfiguration(setup);
    await fillPatchMonSource(setup, 'invalid-fixture', 'Invalid PatchMon credentials');
    await setup.getByLabel('API key').fill('invalid-fixture-key');
    await setup.getByRole('button', { name: 'Save source' }).click();
    await setup.waitForLoadState('networkidle');
    const invalid = setup.locator('tr').filter({ hasText: 'Invalid PatchMon credentials' });
    const rejected = setup.waitForResponse(r => r.request().method() === 'POST' && r.url().endsWith('/security-centre/test'));
    await invalid.getByRole('button', { name: 'Test current' }).click();
    await setup.waitForLoadState('networkidle');
    const body = await setup.locator('body').innerText();
    if ((await rejected).status() !== 422 || await setup.getByRole('alert').innerText() !== 'PatchMon credentials are incomplete or invalid.') throw new Error('Expected credential rejection');
    if (await setup.getByLabel('API secret').inputValue()) throw new Error('Secret repopulated');
    if (body.includes(patchmonFixtureApiSecret)) throw new Error('provider secret was rendered after failed validation');
    await shot(setup, '1920x1080-configuration-error-dark');
  });
  await run('configure-test-enable-activate-through-ui', async () => {
    await navigateToSecurityCentreConfiguration(setup);
    const sourceRow = setup.locator('tr').filter({ hasText: 'Browser PatchMon fixture' });
    await sourceRow.getByRole('button', { name: 'Test current' }).click();
    await setup.waitForLoadState('networkidle');
    await cells(rowFor(setup, 'Browser PatchMon fixture'), {1:'patchmon',2:'Validated',3:'Never'});
    const validatedSourceRow = setup.locator('tr').filter({ hasText: 'Browser PatchMon fixture' });
    await validatedSourceRow.getByRole('button', { name: 'Enable source' }).click();
    await setup.waitForLoadState('networkidle');
    await setup.getByRole('button', { name: 'Activate Security Centre' }).click();
    await setup.waitForLoadState('networkidle');
    if (!(await setup.locator('body').innerText()).match(/Active/i)) throw new Error('Security Centre did not activate through the UI');
    await assignSecurityCentrePermission(setup);
  });
  await run('activated-shell-light-dark-and-dropdown', async () => {
    await setup.goto(`${base}/`, { waitUntil: 'networkidle' });
    await openSecurityCentreOverview(setup);
    await card(setup, 'Lifecycle', 'Active');
    await cells(rowFor(setup, 'Browser PatchMon fixture'), {1:'patchmon',3:'Validated'});
    if (await setup.locator('[data-sidebar-menu="security-centre"]').count() !== 1) throw new Error('Security Centre sidebar entry missing');
    if (await setup.locator('[data-sidebar-menu="security-centre"] a').count() !== 2) throw new Error('Security Centre dropdown contains an unimplemented or missing link');
    await setup.getByRole('link', { name: 'Patch Compliance', exact: true }).click();
    await setup.waitForLoadState('networkidle');
    if (!(await setup.locator('h1').innerText()).includes('Patch Compliance')) throw new Error('Patch Compliance route did not render');
    await noOverflow(setup, '1920x1080 active dark');
    await shot(setup, '1920x1080-active-dark');
    await setup.locator('[data-theme-toggle]').click();
    if (await setup.locator('html').getAttribute('data-kaya-theme') !== 'light') throw new Error('light theme did not apply');
    await noOverflow(setup, '1920x1080 active light');
    await shot(setup, '1920x1080-active-light');
  });
  await run('synchronise-and-verify-provider-data', async () => {
    await setup.goto(`${base}/`, { waitUntil: 'networkidle' });
    await openSecurityCentreOverview(setup);
    await setup.getByRole('button', { name: 'Synchronise now' }).first().click();
    await setup.waitForLoadState('networkidle');
    await cells(rowFor(setup, 'Browser PatchMon fixture'), {1:'patchmon', 2:'Healthy', 3:'Validated'});
    await card(setup, 'Outstanding updates', '2');
    await card(setup, 'Security updates', '1');
    await card(setup, 'Monitored hosts', '1');
    await cells(rowFor(setup, 'Fixture Server'), {1:'Ubuntu 24.04',3:'Updates Pending',4:'2; 1 security'});
    await shot(setup, '1920x1080-synced');
    await setup.getByRole('link', {name:'Patch Compliance', exact:true}).click();
    await cells(rowFor(setup, 'Fixture Server'), {1:'Current (reporting)',2:'Updates Pending',3:'2',4:'1'});
    await rowFor(setup, 'Fixture Server').getByRole('link', {name:'Details'}).click();
    await card(setup, 'Information state', 'Current');
    await cells(rowFor(setup, 'openssl'), {1:'1.0',2:'1.1',4:'Yes'});
    await shot(setup, '1920x1080-host-detail-evidence');
  });
  await run('multi-source-and-disable-reactivate', async () => {
    await navigateToSecurityCentreConfiguration(setup);
    await fillPatchMonSource(setup, 'browser-fixture-two', 'Second PatchMon fixture');
    await setup.getByRole('button', { name: 'Save source' }).click();
    await setup.waitForLoadState('networkidle');
    await lifecycle(setup, 'Active');
    const second = setup.locator('tr').filter({ hasText: 'Second PatchMon fixture' });
    await second.getByRole('button', { name: 'Test current' }).click();
    await setup.waitForLoadState('networkidle');
    await setup.locator('tr').filter({ hasText: 'Second PatchMon fixture' }).getByRole('button', { name: 'Enable source' }).click();
    await setup.waitForLoadState('networkidle');
    if (!(await setup.locator('body').innerText()).includes('Browser PatchMon fixture')) throw new Error('first source was lost while adding second source');
    const first = setup.locator('tr').filter({ hasText: 'Browser PatchMon fixture' });
    await first.getByRole('button', { name: 'Disable source' }).click();
    await setup.waitForLoadState('networkidle');
    await setup.goto(`${base}/`, { waitUntil: 'networkidle' });
    await openSecurityCentreOverview(setup);
    await cells(rowFor(setup, 'Browser PatchMon fixture'), {2:'Disabled', 3:'Validated'});
    await cells(rowFor(setup, 'Fixture Server'), {3:'Unknown',4:'Unknown'});
    await card(setup, 'Outstanding updates', 'Unknown');
    await card(setup, 'Security updates', 'Unknown');
    await shot(setup, '1920x1080-unavailable');
    await navigateToSecurityCentreConfiguration(setup);
    await setup.locator('tr').filter({ hasText: 'Browser PatchMon fixture' }).getByRole('button', { name: 'Enable source' }).click();
    await setup.waitForLoadState('networkidle');
    await second.getByRole('button', {name:'Remove'}).click();
    await setup.waitForLoadState('networkidle');
    if (await second.count()) throw new Error('Removed source still present');
    await lifecycle(setup, 'Active');
    await setup.getByRole('button', { name: 'Disable Security Centre' }).click();
    await setup.waitForLoadState('networkidle');
    await lifecycle(setup, 'Disabled');
    await setup.goto(`${base}/`, { waitUntil: 'networkidle' });
    if (await setup.locator('[data-sidebar-menu="security-centre"]').count()) throw new Error('disabled module remained in sidebar');
    await navigateToSecurityCentreConfiguration(setup);
    await setup.getByRole('button', { name: 'Activate Security Centre' }).click();
    await setup.waitForLoadState('networkidle');
    await lifecycle(setup, 'Active');
    await assignSecurityCentrePermission(setup);
  });
  for (const viewport of [{ width: 1280, height: 800, name: '1280x800' }, { width: 390, height: 844, name: '390x844' }]) {
    await run(`${viewport.name}-responsive`, async () => {
      const page = await newPage({ width: viewport.width, height: viewport.height });
      await login(page);
      await page.goto(`${base}/`, { waitUntil: 'networkidle' });
      await openSecurityCentreOverview(page);
      await noOverflow(page, viewport.name);
      await shot(page, `${viewport.name}-active-dark`);
      await page.locator('[data-theme-toggle]').click();
      await noOverflow(page, `${viewport.name} light`);
      await shot(page, `${viewport.name}-active-light`);
      await page.close();
    });
  }
  await run('browser-errors', async () => {
    if (evidence.pageErrors.length) throw new Error(evidence.pageErrors.join(' | '));
    const errors = evidence.http.filter(r => r.status >= 400);
    if (errors.length !== 1 || errors[0].status !== 422 || !errors[0].path.endsWith('/security-centre/test')) throw new Error(JSON.stringify(errors));
    const unexpected = evidence.console.filter(message => !/favicon|ResizeObserver/i.test(message));
    const expectedIndex = unexpected.findIndex(m => m.includes('422 (Unprocessable Content)'));
    if (expectedIndex >= 0) unexpected.splice(expectedIndex, 1);
    if (unexpected.length) throw new Error(unexpected.join(' | '));
  });
} finally {
  await fs.writeFile(`${artifacts}/results.json`, JSON.stringify({ results, evidence }, null, 2));
  for (const context of contexts) await context.close();
  await browser.close();
}

if (results.some(result => result.status === 'FAIL')) process.exitCode = 1;
