import { before, test } from 'node:test';
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import { copyFileSync, cpSync, mkdtempSync, readFileSync, realpathSync, rmSync } from 'node:fs';
import { resolve } from 'node:path';
import { execFileSync } from 'node:child_process';

const artifact = process.env.ACCOUNTS_ARTIFACT_DIR;
const root = resolve(artifact ?? 'dist');
before(() => {
  if (!artifact) execFileSync(process.execPath, ['tools/build.mjs']);
});

test('the shipped root module serves the public routes and fails closed', async () => {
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
    for (const [weight, face] of [[400, 'Regular'], [600, 'SemiBold'], [700, 'Bold']]) {
      const font = await get('/assets/plex-1.3.6-' + weight + '.woff2');
      assert.equal(font.status, 200);
      assert.equal(font.headers.get('Content-Type'), 'font/woff2');
      assert.equal(font.headers.get('Cache-Control'), 'public, max-age=31536000, immutable');
      assert.equal(font.headers.get('Cross-Origin-Resource-Policy'), 'same-origin');
      assert.deepEqual(Buffer.from(await font.arrayBuffer()), readFileSync('workers/accounts/fonts/IBMPlexSans-' + face + '-Latin1.woff2'));
    }
    const unknown = await get('/assets/plex-1.3.6-500.woff2');
    assert.equal(unknown.status, 404);
    assert.equal(unknown.headers.get('Cache-Control'), 'no-store');
    const css = await get('/assets/accounts.css');
    assert.equal(css.status, 200);
    assert.match(css.headers.get('Content-Type'), /^text\/css/);
    const head = await worker.fetch(origin + '/login', { method: 'HEAD' });
    assert.equal(head.status, 404);
    assert.equal(await head.text(), '');
    const page = await get('/login');
    assert.equal(page.status, 200);
    assert.match(await page.text(), /<form/);
  } finally { await mf.dispose(); }
});

async function checkUpload(dir, config, entry, flags = []) {
  const output = resolve(dir, 'upload.bin');
  execFileSync(process.execPath, [
    'ci/deploy-toolchain/node_modules/wrangler/bin/wrangler.js', 'deploy', '--dry-run', '--no-bundle',
    '--config', resolve(dir, 'payload', config), '--outfile', output, ...flags,
  ], { env: { ...process.env, WRANGLER_SEND_METRICS: 'false' } });
  const data = readFileSync(output);
  const boundary = data.subarray(2, data.indexOf('\r\n')).toString();
  const upload = await new Response(data, {
    headers: { 'Content-Type': 'multipart/form-data; boundary=' + boundary },
  }).formData();
  assert.deepEqual([...upload.keys()].sort(), ['index.js', 'metadata']);
  assert.equal(JSON.parse(upload.get('metadata')).main_module, 'index.js');
  assert.deepEqual(Buffer.from(await upload.get('index.js').arrayBuffer()), readFileSync(resolve(root, entry)));
}

test('Wrangler uploads exactly the selected bundle in each environment', async t => {
  const dir = mkdtempSync(resolve('.upload-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const payload = resolve(dir, 'payload');
  cpSync(root, payload, { recursive: true });
  for (const env of ['production', 'staging']) {
    await checkUpload(dir, 'wrangler.json', 'index.js', ['--env', env === 'staging' ? env : '']);
    copyFileSync('workers/backup/wrangler.' + env + '.json', resolve(payload, 'backup-wrangler.json'));
    await checkUpload(dir, 'backup-wrangler.json', 'workers/backup/src/index.js');
  }
});
