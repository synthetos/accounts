import { test } from 'node:test';
import assert from 'node:assert/strict';
import { fixture, sha } from './fixture.mjs';

test('login HTML pins the invited account cue and the original open signup page', async () => {
  const f = fixture();
  try {
    for (const [open, digest] of [
      ['false', 'd0f5ad44916fed703f246581cb96d4b935ef5d40f5f214f35487905dfbdbc53c'],
      ['true', '870b627eecb99e7cdef6223829f3a1f6c0890391f5c25b0343ab75803fab9ebc'],
    ]) {
      f.env.OPEN_SIGNUP = open;
      const response = await f.call('/login?return_to=/account');
      assert.equal(response.status, 200);
      // Preserve the fixed expiry and every byte except the nonce-dependent MAC.
      const html = await response.text();
      assert.equal(sha(html.replace(/(name="csrf" value="\d+\.)[\w-]{43}"/, '$1MAC"')), digest);
    }
  } finally { f.close(); }
});

test('login rejects a quoted return path without reflecting it', async () => {
  const f = fixture();
  try {
    const path = '/account" data-probe="untrusted';
    const response = await f.call('/login?return_to=' + encodeURIComponent(path));
    assert.equal(response.status, 400);
    assert.doesNotMatch(await response.text(), /data-probe/);
  } finally { f.close(); }
});

test('sign-in renderers escape text, form values and recovery URLs', async () => {
  const { loginForm, expiredLink, cancelledSignIn } = await import('../src/sign-in-page.ts');
  const input = '<x/>"\'&';
  const encoded = '&lt;x/&gt;&quot;&#39;&amp;';
  const body = loginForm({ heading: input, action: '/login' }, false, input, input);
  assert.ok(body.includes('<h2>' + encoded + '</h2>'));
  for (const name of ['csrf', 'return_to']) {
    assert.ok(body.includes('name="' + name + '" value="' + encoded + '">'));
  }
  for (const render of [expiredLink, cancelledSignIn]) {
    assert.ok(render(input).includes('href="' + encoded + '"'));
  }
});

test('sign-in consumes the flow before provider calls and stops at consumption on cancellation', async t => {
  const { Store } = await import('../src/store.ts');
  const { GitHubProvider } = await import('../../../packages/idp/src/index.ts');
  const calls = [];
  for (const [type, methods] of [
    [Store, ['rateLimit', 'start', 'consume', 'signIn']],
    [GitHubProvider, ['authorizeUrl', 'exchange', 'profile']],
  ]) {
    for (const method of methods) {
      const original = type.prototype[method];
      t.mock.method(type.prototype, method, function (...args) {
        calls.push(method);
        return original.apply(this, args);
      });
    }
  }
  const f = fixture();
  t.after(f.close);
  const start = ['rateLimit', 'start', 'authorizeUrl'];
  const flow = await f.start();
  assert.deepEqual(calls, start);
  assert.equal((await f.callback(flow)).status, 303);
  assert.deepEqual(calls, [...start, 'consume', 'exchange', 'profile', 'signIn']);

  calls.length = 0;
  const cancelled = await f.callback(await f.start(), { error: 'access_denied' });
  assert.equal(cancelled.status, 400);
  assert.deepEqual(calls, [...start, 'consume']);
});
