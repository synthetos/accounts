import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHmac } from 'node:crypto';
import { signInRoutes } from '../src/sign-in.ts';
import { browserFallback, formProblem } from '../src/recovery.ts';
import { RoleStore } from '../src/role-store.ts';
import { response } from '../src/http.ts';
import { githubWebhook } from '../src/github-webhook.ts';
import { directory } from './people-load.mjs';
import { origin } from './fixture.mjs';

test('expired sign-in retry offers the configured Run home or the local account', async () => {
  for (const home of [null, 'https://run.example/']) {
    const request = new Request(origin + '/login?retry=1&return_to=/authorize/resume/expired');
    const result = await signInRoutes(request, { origin, store: { runHome: async () => home } });
    assert.equal(result.status, 400);
    const html = await result.text();
    assert.ok(html.includes('href="' + (home ?? '/account') + '"'));
    assert.doesNotMatch(html, /<form|resume\/expired/);
    assert.equal(result.headers.get('set-cookie'), null);
  }
});

test('expired forms return to the right page without offering to replay the change', async () => {
  for (const [path, back] of [['/login', '/login'], ['/admin/people/change', '/admin/people'], ['/account/logout', '/account']]) {
    const request = new Request(origin + path, { method: 'POST', headers: { Accept: 'text/html' }, body: 'private-value' });
    const result = formProblem(request, path, 403, 'csrf_denied');
    assert.equal(result.status, 403);
    const html = await result.text();
    assert.ok(html.includes('href="' + back + '"'));
    assert.doesNotMatch(html, /private-value|<form/);
  }
});

test('outage help stays on browser pages and out of API responses', async () => {
  const fallback = (path, accept) => browserFallback(new Request(origin + path, { headers: { Accept: accept } }), 503, 'service_unavailable');
  assert.equal(fallback('/account', 'application/json'), null);
  assert.equal(fallback('/token', 'text/html'), null);
  const result = fallback('/account', 'text/html');
  assert.equal(result.status, 503);
  assert.match(await result.text(), /Accounts is unavailable/);
});

test('People keeps the lookahead row at the start of the next filtered page', async t => {
  const f = await directory();
  t.after(f.close);
  const store = new RoleStore(f.env.IDENTITY);
  const page = n => store.people('PERSON-', { role: 'none', page: n });
  const first = await page(1);
  assert.equal(first.length, 26);
  assert.equal(first[0].login, 'person-003');
  assert.equal(first[25].login, 'person-078');
  assert.deepEqual((await page(2))[0], first[25]);
  assert.deepEqual(await store.people('900078'), [first[25]]);
});

test('only login forms permit GitHub navigation and all forms preserve same-origin referrals', () => {
  for (const login of [true, false]) {
    const { headers } = response('form', 200, {}, { html: true, loginForm: login, formHtml: true });
    assert.equal(headers.get('referrer-policy'), 'same-origin');
    assert.equal(headers.get('cache-control'), 'no-store');
    assert.equal(headers.get('content-security-policy').split('; ').at(-1),
      login ? "form-action 'self' https://github.com" : "form-action 'self'");
  }
});

test('GitHub revocation targets the sender and only acknowledges an applied update', async () => {
  const body = JSON.stringify({ action: 'revoked', sender: { id: 123 } });
  const secret = 'fixture';
  const deliver = revokeFromWebhook => githubWebhook(new Request(origin + '/webhooks/github', {
    method: 'POST', body, headers: {
      'Content-Type': 'application/json; charset=utf-8',
      'X-Hub-Signature-256': 'sha256=' + createHmac('sha256', secret).update(body).digest('hex'),
      'X-GitHub-Event': 'github_app_authorization', 'X-GitHub-Delivery': 'fixture-1',
    },
  }), { revokeFromWebhook }, secret, 100);
  const updates = [];
  const result = await deliver(async (...args) => updates.push(args.slice(2)));
  assert.equal(result.status, 204);
  assert.deepEqual(updates, [['123', 100]]);
  await assert.rejects(deliver(async () => { throw new Error('storage'); }), { status: 409, message: 'webhook_not_applied' });
});
