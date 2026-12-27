import { test } from 'node:test';
import assert from 'node:assert/strict';
import { adminFixture } from './roles-fixture.mjs';
import { setup } from './oidc-fixture.mjs';
import { fixture, origin } from './fixture.mjs';
import { AccountStore } from '../src/account-store.ts';
import { signInRoutes } from '../src/sign-in.ts';
import { Store } from '../src/store.ts';

const actions = ['step-up', 'identities/link', 'identities/unlink', 'sessions/revoke',
  'sessions/revoke-all', 'export', 'delete'].map(path => '/account/' + path);
const people = ['/admin/people/add', '/admin/people/change'];
const post = ['/login', ...actions, ...people, '/introspect', '/token', '/webhooks/github', '/unknown'];
const get = ['/', '/assets/accounts.css', '/login', '/account', '/account/sessions/confirm',
  '/admin/people', '/auth/github/callback', '/.well-known/openid-configuration', '/jwks',
  '/authorize', '/authorize/resume/nope', '/unknown'];

test('security headers cover public, disabled, error, protocol and unmatched responses', async t => {
  const f = fixture();
  t.after(f.close);
  for (const enabled of ['true', 'false']) {
    f.env.AUTH_ENABLED = enabled;
    for (const [method, paths] of [['GET', get], ['POST', post]]) {
      for (const path of paths) {
        const { headers, status } = await f.call(path, { method });
        assert.equal(headers.get('cache-control'), 'no-store', path);
        assert.equal(headers.get('x-frame-options'), 'DENY', path);
        assert.equal(headers.get('x-content-type-options'), 'nosniff', path);
        assert.equal(headers.get('strict-transport-security'), 'max-age=63072000; includeSubDomains', path);
        const csp = headers.get('content-security-policy');
        assert.match(csp, /frame-ancestors 'none'/);
        assert.equal(csp.includes('github.com'), path === '/login' && method === 'GET' && status === 200);
      }
    }
  }
});

test('session and signature checks still precede body reads, even with oversized bodies', async t => {
  const f = await adminFixture();
  t.after(f.close);
  for (const path of [...actions, ...people]) {
    const init = { method: 'POST', body: 'x'.repeat(path.startsWith('/admin') ? 5013 : 4097) };
    assert.equal((await f.call(path, init)).status, path.startsWith('/admin') ? 403 : 401);
    assert.equal((await f.admin(path, init)).status, 413, path);
  }
  const init = { method: 'POST', body: 'x'.repeat(65537) };
  assert.equal((await f.call('/unknown', init)).status, 404);
  assert.equal((await f.call('/login', init)).status, 403);
  const form = await f.form();
  assert.equal((await f.call('/login', { ...init, headers: { Cookie: form.cookie } })).status, 413);
  const headers = { 'Content-Type': 'application/json' };
  assert.equal((await f.call('/webhooks/github', { ...init, headers })).status, 403);
  headers['X-Hub-Signature-256'] = 'sha256=' + '0'.repeat(64);
  assert.equal((await f.call('/webhooks/github', { ...init, headers })).status, 413);
});

test('protocol clients authenticate before the 8192-byte read limit', async t => {
  const f = await setup();
  t.after(f.close);
  for (const path of ['/token', '/introspect']) {
    const headers = { 'Content-Type': 'application/x-www-form-urlencoded' };
    const init = { headers, method: 'POST', body: 'x'.repeat(8193) };
    assert.equal((await f.call(path, init)).status, 401);
    headers.Authorization = 'Basic ' + btoa('forum-synthetos:forum-secret');
    assert.equal((await f.call(path, init)).status, 413);
  }
});

for (const [reason, body, status] of [
  ['oversized body', 'token='.padEnd(8193, 'x'), 413],
  ['duplicate token', 'token=a&token=b', 400],
  ['unknown field', 'token=a&extra=b', 400],
]) {
  test(`authenticated introspection charges the client before rejection for ${reason}`, async t => {
    const f = await setup();
    t.after(f.close);
    const client = 'forum-synthetos';
    const headers = { 'Content-Type': 'application/x-www-form-urlencoded',
      Authorization: 'Basic ' + btoa(client + ':forum-secret') };
    const postBody = () => f.call('/introspect', { method: 'POST', headers, body });
    f.db.prepare('INSERT INTO introspection_rate_limits(client,window_start,attempts) VALUES (?,?,599)').run(client, f.now);
    const attempts = () => f.db.prepare('SELECT attempts FROM introspection_rate_limits WHERE client=?').get(client).attempts;
    const refused = await postBody();
    assert.equal(refused.status, status);
    assert.deepEqual(await refused.json(), { error: 'invalid_request' });
    assert.equal(attempts(), 600);
    const limited = await postBody();
    assert.equal(limited.status, 429);
    assert.deepEqual(await limited.json(), { error: 'rate_limited' });
    assert.equal(attempts(), 601);
  });
}

for (const length of [42, 44]) {
  test(`callback refuses a ${length}-character state before reading or consuming a flow`, async t => {
    const f = fixture();
    t.after(f.close);
    const flow = await f.start();
    const state = 'a'.repeat(length);
    const peek = t.mock.method(AccountStore.prototype, 'peek');
    const consume = t.mock.method(Store.prototype, 'consume');
    const stored = () => f.db.prepare('SELECT * FROM auth_requests').all();
    const before = stored();
    assert.equal(before.length, 1);

    const response = await f.callback(flow, { state });
    assert.equal(response.status, 400);
    assert.equal(await response.text(), 'request_refused');
    assert.equal(peek.mock.callCount(), 0);

    // The management callback normally rejects these requests before sign-in sees them.
    const callback = origin + '/auth/github/callback';
    const request = new Request(callback + '?state=' + state + '&code=fixture-code',
      { headers: { Cookie: flow.cookie } });
    const store = new Store(f.env.IDENTITY, f.env.GITHUB_ALLOWED_IDS);
    await assert.rejects(signInRoutes(request, store, { now: f.now }, { origin, callback }), error => {
      assert.equal(consume.mock.callCount(), 0, 'malformed state must be rejected before store.consume');
      assert.equal(error.status, 400);
      assert.equal(error.message, 'request_refused');
      return true;
    });
    assert.deepEqual(stored(), before);
    assert.equal(f.exchangeCalls, 0);
  });
}

test('cross-origin submissions fail before using a form rate bucket', async t => {
  const f = await adminFixture();
  t.after(f.close);
  const rate = t.mock.method(Store.prototype, 'rateLimit');
  const headers = { Origin: 'https://other.example', 'Sec-Fetch-Site': 'cross-site' };
  for (const path of [...actions, ...people]) {
    const body = new URLSearchParams({ csrf: 'invalid', ...(path.endsWith('/unlink') ? { identity: 'id' } : {}),
      ...(path.endsWith('/revoke') ? { session: 'sid' } : {}) });
    assert.equal((await f.admin(path, { method: 'POST', headers, body })).status, 403, path);
  }
  assert.equal((await f.start(undefined, headers)).response.status, 403);
  assert.equal((await f.call('/unknown', { method: 'POST', headers })).status, 404);
  assert.equal(rate.mock.callCount(), 0);
  assert.equal((await f.start(undefined, { Origin: origin })).response.status, 303);
  assert.equal(rate.mock.callCount(), 1);
});

test('a route outside the response helper still receives restrictive defaults', async () => {
  const { Hono } = await import('hono');
  const { responseHeaders } = await import('../src/middleware/headers.ts');
  const app = new Hono();
  app.use(responseHeaders);
  app.get('/', () => new Response('ok', { headers: { 'Cache-Control': 'public' } }));
  for (const path of ['/', '/missing']) {
    const { headers } = await app.request(path);
    assert.equal(headers.get('cache-control'), 'no-store');
    assert.equal(headers.get('referrer-policy'), 'no-referrer');
    assert.match(headers.get('content-security-policy'), /form-action 'self'$/);
  }
});
