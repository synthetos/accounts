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
    assert.ok(response.headers.getSetCookie().includes(form.cookie.split('=')[0] + '=; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=0'));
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

test('a later change to the same person supersedes the receipt even within the same second', async t => {
  const f = await adminFixture();
  t.after(f.close);
  const receipt = (await f.add('member')).headers.get('Location').split('#')[0];
  const page = async () => (await f.admin(receipt)).text();
  await f.change('12345', 'admin');
  assert.match(await page(), /Saved. @new-person is now member/);
  await f.change('45678', 'tester');
  const updated = await page();
  assert.doesNotMatch(updated, /Saved. @new-person is now member/);
  assert.match(updated, /class="badge">tester/);
});
