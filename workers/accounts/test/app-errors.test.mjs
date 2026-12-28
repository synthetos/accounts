import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createApp } from '../src/app.ts';
import { HttpError } from '../src/security.ts';
import { AuthError } from '../../../packages/auth-core/src/index.ts';
import { fixture, origin } from './fixture.mjs';

function binding(t) {
  const f = fixture();
  t.after(f.close);
  return f.env;
}

test('Only the token endpoint adds Pragma when sign-in is disabled', async () => {
  for (const path of ['/token', '/introspect', '/login']) {
    const res = await createApp().fetch(new Request(origin + path, { method: 'POST' }));
    assert.equal(res.status, 503);
    assert.equal(res.headers.get('Pragma'), path === '/token' ? 'no-cache' : null);
  }
});

test('Invalid origin, clock and provider configuration have the same public refusal', async t => {
  const env = binding(t);
  for (const [deps, config] of [[{}, { ...env, ACCOUNT_ORIGIN: 'http://example.test' }],
    [{ now: () => -1 }, env], [{ provider: { name: 'unknown' } }, env]]) {
    const res = await createApp(deps).fetch(new Request(origin + '/account'), config);
    assert.equal(res.status, 503);
    assert.equal(await res.text(), 'service_unavailable');
  }
});

test('Only the token endpoint reports grant errors and only rate limits get a retry time', async t => {
  const env = binding(t);
  for (const path of ['/introspect', '/token']) {
    for (const [status, code] of [[400, path === '/token' ? 'invalid_grant' : 'invalid_request'],
      [429, 'rate_limited'], [500, 'server_error']]) {
      const app = createApp({ now() { throw new HttpError(status, 'invalid_grant'); } });
      const res = await app.fetch(new Request(origin + path, { method: 'POST' }), env);
      assert.equal(res.status, status);
      assert.deepEqual(await res.json(), { error: code });
      assert.equal(res.headers.get('Retry-After'), status === 429 ? '60' : null);
      assert.equal(res.headers.get('Pragma'), path === '/token' ? 'no-cache' : null);
    }
  }
});

test('A failed token validation cannot pass its internal message to the client', async t => {
  const env = binding(t);
  const error = new AuthError('invalid_input');
  const app = createApp({ now() { throw error; } });
  assert.deepEqual(await (await app.fetch(new Request(origin + '/token', { method: 'POST' }), env)).json(),
    { error: 'invalid_request' });
});

test('HEAD does not start authorization and the home page redirects to login', async t => {
  const env = binding(t);
  const app = createApp();
  const head = await app.fetch(new Request(origin + '/authorize', { method: 'HEAD' }), env);
  assert.equal(head.status, 404);
  const home = await app.fetch(new Request(origin), env);
  assert.equal(home.status, 303);
  assert.equal(home.headers.get('Location'), '/login');
});

test('A successful authorization redirect has no response body', async t => {
  const { setup } = await import('./oidc-fixture.mjs');
  const f = await setup();
  t.after(f.close);
  assert.equal((await f.authorize()).response.body, null);
});

test('Plain errors hide details from both authentication failures and unexpected exceptions', async t => {
  const env = binding(t);
  for (const [error, status, message] of [[new AuthError('invalid_input'), 403, 'request_refused'],
    [new Error('internal'), 503, 'service_unavailable'], ['unexpected rejection', 503, 'service_unavailable']]) {
    const app = createApp({ now() { throw error; } });
    const res = await app.fetch(new Request(origin + '/account'), env);
    assert.equal(res.status, status);
    assert.equal(await res.text(), message);
  }
});

test('Browser requests get a recovery page when authentication or a service fails', async t => {
  const env = binding(t);
  for (const [error, status, title] of [[new AuthError('invalid_input'), 403, /We couldn’t complete this request/],
    [new Error('internal'), 503, /Accounts is unavailable/]]) {
    const app = createApp({ now() { throw error; } });
    const res = await app.fetch(new Request(origin + '/account', { headers: { Accept: 'text/html' } }), env);
    assert.equal(res.status, status);
    assert.match(res.headers.get('Content-Type'), /text\/html/);
    assert.match(await res.text(), title);
  }
});

test('A failure before route dispatch returns a plain service error', async () => {
  const request = new Request(origin + '/account');
  Object.defineProperty(request, 'method', { get() { throw new Error('request unavailable'); } });
  const res = await createApp().fetch(request);
  assert.equal(res.status, 503);
  assert.equal(await res.text(), 'service_unavailable');
});

test('Sign-in recovery pages require an HTML GET', async t => {
  const env = binding(t);
  const app = createApp({ now() { throw new HttpError(400, 'request_refused'); } });
  for (const [method, accept] of [['POST', 'text/html'], ['GET', 'application/json']]) {
    const res = await app.fetch(new Request(origin + '/authorize/resume/code', { method, headers: { Accept: accept } }), env);
    assert.equal(res.status, 400);
    if (method === 'POST') assert.match(await res.text(), /We couldn’t complete this request/);
    else assert.equal(await res.text(), 'request_refused');
  }
});
