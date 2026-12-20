import fs from 'node:fs/promises';
import { execFileSync } from 'node:child_process';
import { chromium } from 'playwright';

const base = process.env.BASE_URL || 'http://127.0.0.1:18183';
const artifacts = process.env.ARTIFACT_DIR;
const setupToken = process.env.KAYA_SETUP_TOKEN;
const password = 'Phase1A-browser-password-012345';
if (!artifacts || !setupToken) throw new Error('ARTIFACT_DIR and KAYA_SETUP_TOKEN are required');
await fs.mkdir(artifacts, { recursive: true });

const results = [];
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
function seed(mode) {
  execFileSync(process.env.PYTHON || 'python', ['scripts/phase1a_browser_seed.py', mode], { stdio: 'inherit', env: process.env });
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
    await setup.goto(`${base}/system/site-administration/security-centre`, { waitUntil: 'networkidle' });
    if (!(await setup.locator('body').innerText()).match(/Security Centre configuration|disabled/i)) throw new Error('configuration disabled state missing');
    await shot(setup, '1920x1080-configuration-disabled-dark');
    seed('draft');
    await setup.reload({ waitUntil: 'networkidle' });
    if (!(await setup.locator('body').innerText()).match(/Setup required/i)) throw new Error('draft/setup-required state missing');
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
  seed('activate');
  await run('activated-shell-light-dark-and-dropdown', async () => {
    await setup.goto(`${base}/security-centre`, { waitUntil: 'networkidle' });
    if ((await setup.locator('body').innerText()).includes('Phase 1A test fixture') === false) throw new Error('activated source not rendered');
    if (await setup.locator('[data-sidebar-menu="security-centre"]').count() !== 1) throw new Error('Security Centre sidebar entry missing');
    if (await setup.locator('[data-sidebar-menu="security-centre"] a').count() < 5) throw new Error('Security Centre dropdown incomplete');
    await noOverflow(setup, '1920x1080 active dark');
    await shot(setup, '1920x1080-active-dark');
    await setup.locator('[data-theme-toggle]').click();
    if (await setup.locator('html').getAttribute('data-kaya-theme') !== 'light') throw new Error('light theme did not apply');
    await noOverflow(setup, '1920x1080 active light');
    await shot(setup, '1920x1080-active-light');
  });
  for (const viewport of [{ width: 1280, height: 800, name: '1280x800' }, { width: 390, height: 844, name: '390x844' }]) {
    await run(`${viewport.name}-responsive`, async () => {
      const page = await newPage({ width: viewport.width, height: viewport.height });
      await login(page);
      await page.goto(`${base}/security-centre`, { waitUntil: 'networkidle' });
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
    const unexpected = evidence.console.filter(message => !/favicon|ResizeObserver/i.test(message));
    if (unexpected.length) throw new Error(unexpected.join(' | '));
  });
} finally {
  await fs.writeFile(`${artifacts}/results.json`, JSON.stringify({ results, evidence }, null, 2));
  for (const context of contexts) await context.close();
  await browser.close();
}

if (results.some(result => result.status === 'FAIL')) process.exitCode = 1;
