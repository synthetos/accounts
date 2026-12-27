import { test } from 'node:test';
import assert from 'node:assert/strict';
import { fixture } from './fixture.mjs';
import { adminFixture } from './roles-fixture.mjs';

async function checkCooldown(response, back) {
  assert.equal(response.status, 429);
  assert.match(response.headers.get('content-type'), /^text\/html/);
  const body = await response.text();
  assert.match(body, /10 minutes/);
  assert.ok(body.includes('href="' + back + '"'));
  assert.doesNotMatch(body, /<form|try_again_later/);
}

test('browser sign-in gives the wait time and a fresh form after too many attempts', async t => {
  const f = fixture();
  t.after(f.close);
  for (let i = 0; i < 10; i++) assert.equal((await f.start()).response.status, 303);
  await checkCooldown((await f.start(undefined, { Accept: 'text/html' })).response, '/login');
  assert.equal(await (await f.start()).response.text(), 'try_again_later');
  f.now += 600;
  assert.equal((await f.start()).response.status, 303);
});

test('People lookup gives a link back to People during the wait', async t => {
  const f = await adminFixture();
  t.after(f.close);
  for (let i = 0; i < 10; i++) await f.add();
  await checkCooldown(await f.post('add', { login: 'new-person', role: 'member', reason: 'test' },
    { Accept: 'text/html' }), '/admin/people');
  assert.equal(f.lookupCalls.length, 10);
});

test('verification attempts return to the account page during the wait', async t => {
  const f = await adminFixture();
  t.after(f.close);
  const html = await (await f.admin('/account')).text();
  const csrf = html.match(/action="\/account\/step-up"><input type="hidden" name="csrf" value="([^"]+)"/)[1];
  const submit = () => f.admin('/account/step-up', { method: 'POST',
    headers: { Origin: f.env.ACCOUNT_ORIGIN, 'Sec-Fetch-Site': 'same-origin', Accept: 'text/html' },
    body: new URLSearchParams({ csrf }) });
  for (let i = 0; i < 10; i++) assert.equal((await submit()).status, 200);
  await checkCooldown(await submit(), '/account');
});
