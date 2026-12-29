import assert from 'node:assert/strict';
import { test } from 'node:test';
import { cookie, origin, fixture, sha } from './fixture.mjs';
import { adminFixture } from './roles-fixture.mjs';
import { setup } from './oidc-fixture.mjs';

const browser = { Accept: 'text/html' };
const post = { ...browser, Origin: origin, 'Sec-Fetch-Site': 'same-origin', 'Content-Type': 'application/x-www-form-urlencoded' };
const callback = (f, flow, cookies) => f.call('/auth/github/callback?code=fixture-code&state=' + flow.state,
  { headers: { ...browser, Cookie: cookies ?? flow.cookie } });

async function denied(f) {
  f.env.OPEN_SIGNUP = 'false';
  const { params } = await f.params();
  const auth = await f.call('/authorize?' + params);
  const continuation = cookie(auth, '__Host-acct_authorize');
  const returnTo = new URL(auth.headers.get('Location'), origin).searchParams.get('return_to');
  f.profile = { id: 9876, login: 'visitor', name: 'Visitor', avatar_url: null };
  const flow = await f.start(await f.form(returnTo));
  const result = await callback(f, flow, flow.cookie + '; ' + continuation);
  assert.equal(result.status, 403);
  const retry = (await result.text()).match(/href="([^"]+)">Try another GitHub account/)[1].replaceAll('&amp;', '&');
  return { continuation, retry, returnTo, params };
}

test('switching GitHub accounts resumes the original Run request and asks for the chooser', async t => {
  const f = await setup();
  t.after(f.close);
  const { continuation, retry, returnTo, params } = await denied(f);
  const form = await f.call(retry, { headers: { Cookie: continuation } });
  const html = await form.text();
  assert.match(html, /Continue to Synthetos Run/);
  const action = html.match(/<form method="post" action="([^"]+)"/)[1];
  const response = await f.call(action, { method: 'POST', headers: { ...post, Cookie: cookie(form, '__Host-acct_start') + '; ' + continuation },
    body: new URLSearchParams({ csrf: html.match(/name="csrf" value="([^"]+)"/)[1], return_to: returnTo }) });
  const github = new URL(response.headers.get('Location'));
  assert.equal(github.searchParams.get('prompt'), 'select_account');
  f.expectedChallenge = github.searchParams.get('code_challenge');
  f.profile = { id: 12345, login: 'alice', name: 'Alice', avatar_url: null };
  const state = github.searchParams.get('state');
  const done = await callback(f, { state, cookie: cookie(response, '__Host-acct_oauth_' + sha(state)) });
  assert.equal(done.headers.get('Location'), returnTo);
  const resume = await f.call(returnTo, { headers: { Cookie: cookie(done, '__Host-acct_sid') + '; ' + continuation } });
  const target = new URL(resume.headers.get('Location'));
  assert.equal(target.origin + target.pathname, params.get('redirect_uri'));
  assert.equal(target.searchParams.get('state'), params.get('state'));
});

test('the switch link does not revive an expired Run request', async t => {
  const f = await setup();
  t.after(f.close);
  const { continuation, retry } = await denied(f);
  f.now += 600;
  const response = await f.call(retry, { headers: { Cookie: continuation } });
  assert.equal(response.status, 400);
  assert.match(await response.text(), /sign-in link is unavailable/);
});

test('removing my own access confirms the saved change and signs me out', async t => {
  const f = await adminFixture();
  t.after(f.close);
  assert.equal((await f.change('12345', 'remove')).status, 409);
  await f.add('admin');
  const saved = await f.change('12345', 'remove');
  assert.equal(saved.status, 200);
  const html = await saved.text();
  assert.ok(html.includes('<section class="signin"><h2>Saved</h2><p>You removed your access and are signed out.</p></section>'));
  assert.doesNotMatch(html, /Sign in again|href="\/login"/);
  assert.equal(cookie(saved, '__Host-acct_sid'), '__Host-acct_sid=');
  assert.equal((await f.admin('/account')).headers.get('Location'), '/login');
});

test('two GitHub sign-ins in the same browser can finish in either tab', async t => {
  const f = fixture();
  t.after(f.close);
  const first = await f.start();
  const second = await f.start();
  const jar = new Map();
  for (const flow of [first, second]) jar.set(...flow.cookie.split('='));
  const cookies = () => [...jar].map(pair => pair.join('=')).join('; ');
  for (const flow of [first, second]) {
    f.expectedChallenge = flow.authorization.searchParams.get('code_challenge');
    const res = await callback(f, flow, cookies());
    assert.equal(res.status, 303);
    assert.equal(cookie(res, flow.cookie.split('=')[0]), flow.cookie.split('=')[0] + '=');
    jar.delete(flow.cookie.split('=')[0]);
  }
});

test('wrong, missing and expired GitHub returns offer a fresh start without spending a valid request', async t => {
  const f = fixture();
  t.after(f.close);
  const first = await f.start();
  const other = await f.start();
  for (const cookies of ['', other.cookie, first.cookie]) {
    if (cookies === first.cookie) f.now += 600;
    const res = await callback(f, first, cookies);
    assert.equal(res.status, 400);
    const text = await res.text();
    assert.ok(text.includes('<p>Start sign-in again.</p>'));
    assert.match(text, /href="\/login">Start again/);
    assert.ok(!text.includes(first.state));
  }
  assert.equal(f.exchangeCalls, 0);
  assert.equal(f.db.prepare('SELECT count(*) n FROM auth_requests WHERE used_at IS NOT NULL').get().n, 0);
});

test('expired GitHub verification links back to the account', async t => {
  const f = await adminFixture();
  t.after(f.close);
  const dashboard = await (await f.admin('/account')).text();
  const csrf = dashboard.match(/action="\/account\/step-up"><input type="hidden" name="csrf" value="([^"]+)"/)[1];
  const verify = await f.admin('/account/step-up', { method: 'POST', headers: post, body: new URLSearchParams({ csrf }) });
  const state = (await verify.text()).match(/state=([\w-]{43})/)[1];
  f.now += 601;
  const result = await callback(f, { state, cookie: f.sid });
  assert.equal(result.status, 403);
  const html = await result.text();
  assert.match(html, /href="\/account">Your account/);
  assert.doesNotMatch(html, /verification_refused|fixture-code/);
});

test('a second sign-out from an old tab links back to the session list', async t => {
  const f = await adminFixture();
  t.after(f.close);
  await f.callback(await f.start());
  const dashboard = await (await f.admin('/account')).text();
  const forms = [...dashboard.matchAll(/name="csrf" value="([^"]+)"><input type="hidden" name="session" value="([^"]+)"/g)];
  const [, csrf, session] = forms[1];
  const revoke = () => f.admin('/account/sessions/revoke', { method: 'POST', headers: post, body: new URLSearchParams({ csrf, session }) });
  assert.equal((await revoke()).status, 303);
  const stale = await revoke();
  assert.equal(stale.status, 403);
  const html = await stale.text();
  assert.match(html, /href="\/account">Your account/);
  assert.doesNotMatch(html, /action_refused/);
  assert.equal((await f.admin('/account')).status, 200);
});

for (const signup of ['true', 'false']) {
  test('removed access stays distinct from a missing invitation with OPEN_SIGNUP=' + signup, async t => {
    const f = await adminFixture();
    t.after(f.close);
    await f.add('admin');
    await f.change('12345', 'remove');
    f.env.OPEN_SIGNUP = signup;
    const result = await callback(f, await f.start());
    assert.equal(result.status, 403);
    const html = await result.text();
    assert.match(html, /Access removed/);
    assert.doesNotMatch(html, /invit|fixture-user|Access review|12345/i);
    assert.equal(cookie(result, '__Host-acct_sid'), undefined);
  });
}
