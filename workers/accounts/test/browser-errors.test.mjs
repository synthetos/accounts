import { test } from 'node:test';
import assert from 'node:assert/strict';
import { adminFixture } from './roles-fixture.mjs';

const html = { Accept: 'text/html' };
async function recovery(response, status, message, href) {
  assert.equal(response.status, status);
  assert.match(response.headers.get('content-type'), /text\/html/);
  assert.equal(response.headers.get('cache-control'), 'no-store');
  const text = await response.text();
  assert.match(text, message);
  assert.ok(text.includes(`href="${href}"`));
  assert.doesNotMatch(text, /private-value|<form|<script/);
}

test('an expired People form offers a fresh page without applying the edit', async () => {
  const f = await adminFixture();
  try {
    const csrf = await f.csrf();
    f.now += 601;
    const response = await f.post('add', { csrf, login: 'new-person', role: 'tester', reason: 'private-value' }, html);
    await recovery(response, 403, /form may have expired/, '/admin/people');
    assert.equal(f.lookupCalls.length, 0);
  } finally { f.close(); }
});

test('repeat submission links to current roles without repeating the write', async () => {
  const f = await adminFixture();
  try {
    await f.add();
    const form = { csrf: await f.csrf(), github_id: '45678', revision: await f.revision('45678'), role: 'member', reason: 'private-value' };
    assert.equal((await f.post('change', form, html)).status, 303);
    await recovery(await f.post('change', form, html), 409, /Check the current role/, '/admin/people');
    assert.deepEqual(f.db.prepare("SELECT new_role FROM role_audit WHERE github_id='45678' ORDER BY rowid").all().map(r => r.new_role), ['tester', 'member']);
  } finally { f.close(); }
});

test('lost access mid-page offers account recovery and keeps the refusal', async () => {
  const f = await adminFixture();
  try {
    const csrf = await f.csrf();
    f.db.prepare('UPDATE sessions SET revoked_at=?, revoke_reason=?').run(f.now, 'logout');
    const init = { method: 'POST', headers: html, body: new URLSearchParams({ csrf }) };
    await recovery(await f.admin('/admin/people/change', init), 403, /Access denied/, '/account');
    await recovery(await f.admin('/account/sessions/revoke-all', init), 401, /session has ended/, '/login');
  } finally { f.close(); }
});

test('unknown browser pages offer a safe way home, plain requests stay plain', async () => {
  const f = await adminFixture();
  try {
    for (const path of ['/private-value', '/account/private-value', '/admin/people/private-value']) {
      await recovery(await f.admin(path, { headers: html }), 404, /Page not found/, '/account');
      assert.equal(await (await f.admin(path)).text(), 'Not found.');
    }
  } finally { f.close(); }
});

test('expired confirmation and missing sign-in cookie each return to a fresh form', async () => {
  const f = await adminFixture();
  try {
    const confirm = await (await f.admin('/account/sessions/confirm')).text();
    const csrf = confirm.match(/name="csrf" value="([^"]+)"/)[1];
    f.now += 601;
    const init = { method: 'POST', headers: { ...html, Origin: f.env.ACCOUNT_ORIGIN, 'Sec-Fetch-Site': 'same-origin' }, body: new URLSearchParams({ csrf }) };
    await recovery(await f.admin('/account/sessions/revoke-all', init), 403, /form may have expired/, '/account');
    assert.equal(f.db.prepare('SELECT revoked_at FROM sessions').get().revoked_at, null);
    await recovery(await f.admin('/login', init), 403, /Sign-in did not start/, '/login');
  } finally { f.close(); }
});

test('browser fallback copy stays off protocol routes and plain responses', async t => {
  const f = await adminFixture();
  t.after(f.close);
  const browser = path => f.call(path, { headers: html });
  const api = async path => (await f.call(path, { headers: { Accept: 'application/json' } })).text();
  await recovery(await browser('/auth/github/callback?state=private-value'), 400, /We couldn’t complete this request/, '/account');
  assert.equal(await api('/auth/github/callback'), 'request_refused');
  await recovery(await f.admin('/admin/people?page=0', { headers: html }), 400, /role filter and page number/, '/admin/people');
  f.failure = true;
  const flow = await f.start();
  const failure = await f.call('/auth/github/callback?state=' + flow.state + '&code=fixture-code',
    { headers: { ...html, Cookie: flow.cookie } });
  await recovery(failure, 502, /Sign-in is unavailable/, '/login');
  assert.equal(await (await f.callback(await f.start())).text(), 'sign_in_unavailable');
  f.env.IDENTITY = undefined;
  await recovery(await browser('/account'), 503, /Accounts is unavailable/, '/account');
  assert.equal(await api('/account'), 'service_unavailable');
  assert.equal(await (await browser('/jwks')).text(), 'service_unavailable');
  assert.deepEqual(await (await browser('/token')).json(), { error: 'server_error' });
  f.env.AUTH_ENABLED = 'false';
  assert.match(await (await browser('/login')).text(), /Sign-in is turned off/);
  assert.equal(await api('/login'), 'Identity service is not enabled.');
  assert.equal(await (await browser('/token')).text(), 'Identity service is not enabled.');
});

test('the disabled and unavailable HTML pages can still load the public stylesheet', async t => {
  const f = await adminFixture();
  t.after(f.close);
  for (const config of [{ AUTH_ENABLED: 'false' }, { AUTH_ENABLED: 'true', IDENTITY: undefined }]) {
    Object.assign(f.env, config);
    const page = await f.call('/login', { headers: html });
    assert.equal(page.status, 503);
    const href = (await page.text()).match(/rel="stylesheet" href="([^"]+)"/)[1];
    const sheet = await f.call(href, { headers: { Accept: 'text/css' } });
    assert.equal(sheet.status, 200);
    assert.match(sheet.headers.get('content-type'), /^text\/css/);
    assert.equal(sheet.headers.get('x-content-type-options'), 'nosniff');
    assert.match(await sheet.text(), /\.signin/);
    assert.equal((await f.call(href, { method: 'POST' })).status, 503);
  }
});
