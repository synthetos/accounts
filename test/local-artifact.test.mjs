import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import { realpathSync } from 'node:fs';
import { resolve } from 'node:path';
import { execFileSync } from 'node:child_process';

test('the shipped root module serves the public routes and fails closed', async () => {
  const artifact = process.env.ACCOUNTS_ARTIFACT_DIR;
  if (!artifact) execFileSync(process.execPath, ['tools/build.mjs']);
  const root = resolve(artifact ?? 'dist');
  const load = createRequire(realpathSync('ci/deploy-toolchain/node_modules/wrangler/package.json'));
  const { Miniflare, convertV4MiniflareOptions } = load('miniflare');
  const origin = 'https://accounts.example.test';
  const base = { modulesRoot: root, modules: [{ type: 'ESModule', path: resolve(root, 'index.js') }],
    compatibilityDate: '2026-10-01', outboundService: () => { throw Error('Unexpected network'); } };
  const secret = Buffer.alloc(32, 1).toString('base64url');
  const mf = new Miniflare(convertV4MiniflareOptions({ workers: [
    { ...base, name: 'disabled' },
    { ...base, name: 'enabled', d1Databases: ['IDENTITY'], bindings: {
      AUTH_ENABLED: 'true', ACCOUNT_ORIGIN: origin, GITHUB_CLIENT_ID: 'fixture', GITHUB_CLIENT_SECRET: 'fixture',
      GITHUB_APP_ID: '123456', FORM_KEY: secret, RATE_KEY: secret, OAUTH_STATE_KEY: secret, GITHUB_WEBHOOK_SECRET: secret,
    } },
  ] }));
  try {
    const disabled = await mf.dispatchFetch(origin + '/');
    assert.equal(disabled.status, 503);
    assert.equal(disabled.headers.get('Cache-Control'), 'no-store');
    const worker = await mf.getWorker('enabled');
    const get = path => worker.fetch(origin + path, { redirect: 'manual' });
    // Accounts has no dedicated health route. Discovery checks its configured public HTTP surface.
    assert.equal((await get('/health')).status, 404);
    assert.equal((await get('/unknown')).status, 404);
    const discovery = await get('/.well-known/openid-configuration');
    assert.equal(discovery.status, 200);
    assert.equal((await discovery.json()).issuer, origin);
    const css = await get('/assets/accounts.css');
    assert.equal(css.status, 200);
    assert.match(css.headers.get('Content-Type'), /^text\/css/);
    const page = await get('/login');
    assert.equal(page.status, 200);
    assert.match(await page.text(), /<form/);
  } finally { await mf.dispose(); }
});
