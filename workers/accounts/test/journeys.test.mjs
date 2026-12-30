import { test } from 'node:test';
import assert from 'node:assert/strict';
import { adminFixture } from './roles-fixture.mjs';
import { setup } from './oidc-fixture.mjs';
import { origin } from './fixture.mjs';

function currentCookies(...pairs) {
  return [...new Map(pairs.map(pair => [pair.split('=')[0], pair])).values()].join('; ');
}

test('two login forms can both start with the current browser cookies', async t => {
  const f = await setup();
  t.after(f.close);
  const a = await f.form('/account');
  const b = await f.form('/account');
  const Cookie = currentCookies(a.cookie, b.cookie);
  for (const form of [a, b]) {
    const { response } = await f.start(form, { Cookie });
    assert.equal(response.status, 303);
    // The form stays usable for its ten minutes, so a repeated press starts again.
    assert.ok(!response.headers.getSetCookie().some(line => line.startsWith(form.cookie.split('=')[0] + '=')));
  }
});

test('two authorization continuations resume with their own client state', async t => {
  const f = await setup();
  t.after(f.close);
  async function begin() {
    const { params } = await f.params();
    const res = await f.call('/authorize?' + params);
    const path = new URL(res.headers.get('Location'), origin).searchParams.get('return_to');
    return { path, state: params.get('state'), pair: res.headers.get('Set-Cookie').split(';')[0] };
  }
  const a = await begin();
  const b = await begin();
  const Cookie = currentCookies(f.accountCookie, a.pair, b.pair);
  for (const tab of [a, b]) {
    const res = await f.call(tab.path, { headers: { Cookie } });
    assert.equal(res.status, 303);
    assert.equal(new URL(res.headers.get('Location')).searchParams.get('state'), tab.state);
    assert.ok(res.headers.get('Set-Cookie').startsWith(tab.pair.split('=')[0] + '=;'));
  }
});

test('People recovery distinguishes missing browser cookies from plain requests and revoked sessions', async t => {
  const f = await adminFixture();
  t.after(f.close);
  const path = '/admin/people/add';
  const post = { method: 'POST', headers: { Accept: 'text/html' } };
  const missing = await f.call(path, post);
  assert.equal(missing.status, 401);
  assert.match(await missing.text(), /href="\/login"/);
  assert.equal((await f.call(path, { method: 'POST' })).status, 403);
  f.db.prepare("UPDATE sessions SET revoked_at=?, revoke_reason='logout'").run(f.now);
  f.now = f.db.prepare('SELECT idle_expires_at FROM sessions').get().idle_expires_at + 1;
  assert.equal((await f.admin(path, post)).status, 403);
});

test('expired People submissions offer sign-in and leave roles unchanged', async t => {
  const f = await adminFixture();
  t.after(f.close);
  await f.add('member');
  const csrf = await f.csrf();
  f.now = f.db.prepare('SELECT idle_expires_at FROM sessions').get().idle_expires_at + 1;
  const res = await f.admin('/admin/people/change', { method: 'POST',
    headers: { Origin: origin, Accept: 'text/html', 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ csrf, github_id: '45678', role: 'tester', reason: 'Review', revision: '1' }) });
  assert.equal(res.status, 401);
  assert.match(await res.text(), /Your session has ended/);
  assert.equal((await f.roles.people('45678'))[0].role, 'member');
});

test('a later change to the same person supersedes the receipt even within the same second', async t => {
  const f = await adminFixture();
  t.after(f.close);
  const receipt = (await f.add('member')).headers.get('Location').split('#')[0];
  const page = async () => (await f.admin(receipt)).text();
  await f.change('12345', 'admin');
  assert.match(await page(), /Saved. @new-person was assigned the member role/);
  await f.change('45678', 'tester');
  const updated = await page();
  assert.doesNotMatch(updated, /Saved. @new-person was assigned the member role/);
  assert.match(updated, /class="badge">tester/);
});
