import assert from 'node:assert/strict';
import { test } from 'node:test';
import { Hono } from 'hono';
import { responseHeaders } from '../src/middleware/headers.ts';

test('immutable redirects keep their destination and receive the security headers', async () => {
  const destination = 'https://example.test/return?step=2';
  const redirect = Response.redirect(destination, 303);
  const app = new Hono();
  app.use(responseHeaders);
  app.get('/', () => redirect);

  const res = await app.request('/');
  assert.equal(res.status, 303);
  assert.equal(res.headers.get('location'), destination);
  assert.equal(res.body, null);
  assert.equal(res.headers.get('cache-control'), 'no-store');
  assert.equal(res.headers.get('x-content-type-options'), 'nosniff');
  assert.equal(res.headers.get('x-frame-options'), 'DENY');
  assert.equal(res.headers.get('referrer-policy'), 'no-referrer');
  assert.match(res.headers.get('content-security-policy'), /form-action 'self'$/);
  assert.equal(redirect.headers.has('cache-control'), false);
});

test('repairing cache policy preserves status, body, cookies and form policies', async () => {
  const headers = new Headers({
    'Cache-Control': 'public',
    'Content-Security-Policy': "form-action 'self' https://github.com",
    'Referrer-Policy': 'same-origin',
  });
  const cookies = ['one=first; HttpOnly', 'two=second; HttpOnly'];
  for (const cookie of cookies) headers.append('Set-Cookie', cookie);
  const app = new Hono();
  app.use(responseHeaders);
  app.get('/', () => new Response('login', { status: 401, statusText: 'Sign in', headers }));

  const res = await app.request('/');
  assert.equal(res.status, 401);
  assert.equal(res.statusText, 'Sign in');
  assert.equal(await res.text(), 'login');
  assert.deepEqual(res.headers.getSetCookie(), cookies);
  assert.equal(res.headers.get('cache-control'), 'no-store');
  assert.equal(res.headers.get('content-security-policy'), headers.get('content-security-policy'));
  assert.equal(res.headers.get('referrer-policy'), 'same-origin');
});
