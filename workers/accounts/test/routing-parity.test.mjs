import { test } from 'node:test';
import assert from 'node:assert/strict';
import { fixture, origin } from './fixture.mjs';

test('only the exact GET stylesheet bypasses disabled Accounts', async t => {
  const f = fixture();
  t.after(f.close);
  for (const [method, path, status] of [
    ['GET', '/assets/accounts.css?v=1', 200], ['HEAD', '/assets/accounts.css', 503],
    ['POST', '/assets/accounts.css', 503], ['GET', '/assets/accounts.css/', 503],
    ['GET', '/assets/%61ccounts.css', 503], ['GET', '/unknown', 503],
    ['GET', '/favicon.ico', 200], ['GET', '/apple-touch-icon.png', 200],
    ['HEAD', '/favicon.ico', 503], ['POST', '/apple-touch-icon.png', 503], ['GET', '/favicon.ico/', 503],
  ]) {
    const res = await f.app.fetch(new Request(origin + path, { method }), {});
    assert.equal(res.status, status, method + ' ' + path);
    assert.equal(res.headers.get('cache-control'), 'no-store');
  }
});

test('path spelling, protected subtrees and method checks stay distinct', async t => {
  const f = fixture();
  t.after(f.close);
  for (const [method, path, status] of [
    ['GET', '/log%69n', 404], ['GET', '/Login', 404], ['GET', '/login/', 404],
    ['GET', '//login', 404], ['HEAD', '/login', 404], ['OPTIONS', '/token', 404],
    ['GET', '/webhooks/github', 404], ['POST', '/jwks', 404], ['PUT', '/login', 404],
    ['GET', '/account/unknown', 303], ['POST', '/account/unknown', 401], ['HEAD', '/', 401],
    ['GET', '/admin/people/unknown', 403], ['PUT', '/admin/people', 403],
    ['GET', '/admin/peoples', 404], ['GET', '/account%2Funknown', 404],
  ]) {
    const res = await f.call(path, { method });
    assert.equal(res.status, status, method + ' ' + path);
    assert.equal(res.headers.get('cache-control'), 'no-store');
    assert.equal(res.headers.get('x-frame-options'), 'DENY');
  }
});

test('HEAD and GET keep distinct login statuses', async t => {
  const f = fixture();
  t.after(f.close);
  const res = await f.call('/login', { method: 'HEAD' });
  assert.equal(res.status, 404);
  assert.equal((await f.call('/login')).status, 200);
});
