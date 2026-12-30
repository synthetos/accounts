import { test } from 'node:test';
import assert from 'node:assert/strict';
import { fixture, origin } from './fixture.mjs';
import { setup } from './oidc-fixture.mjs';

const html = { Accept: 'text/html' };
const cleared = (response, form) => response.headers.getSetCookie().some(s => s.startsWith(form.cookie.split('=')[0] + '=;'));
const requests = f => f.db.prepare('SELECT COUNT(*) AS n FROM auth_requests').get().n;

// A browser keeps every cookie change, also from answers it no longer shows.
function jar(...pairs) {
  const cookies = new Map(pairs.map(pair => pair.split('=')));
  return {
    get Cookie() { return [...cookies].map(pair => pair.join('=')).join('; '); },
    keep(response) {
      for (const line of response.headers.getSetCookie()) {
        const [name, value] = line.split(';')[0].split('=');
        if (/Max-Age=0/.test(line)) cookies.delete(name); else cookies.set(name, value);
      }
    },
  };
}

async function submit(f, form, browser) {
  const flow = await f.start(form, { Cookie: browser.Cookie });
  browser.keep(flow.response);
  return flow;
}

// Each GitHub trip checks the PKCE challenge of its own start.
async function returnFrom(f, flow) {
  f.expectedChallenge = flow.authorization.searchParams.get('code_challenge');
  return f.callback(flow);
}

test('the same login form starts a fresh GitHub trip on every submit within its ten minutes', async t => {
  const f = fixture();
  t.after(f.close);
  const form = await f.form('/account');
  const browser = jar(form.cookie);
  const first = await submit(f, form, browser);
  f.now += 599;
  const second = await submit(f, form, browser);
  for (const flow of [first, second]) {
    assert.equal(flow.response.status, 303);
    assert.equal(cleared(flow.response, form), false);
  }
  assert.notEqual(first.state, second.state);
  assert.equal(requests(f), 2);
  for (const flow of [second, first]) {
    const done = await returnFrom(f, flow);
    assert.equal(done.status, 303);
    assert.equal(done.headers.get('Location'), '/account');
  }
});

test('two submits of one form at once both start and both returns stay valid', async t => {
  const f = fixture();
  t.after(f.close);
  const form = await f.form('/account');
  const browser = jar(form.cookie);
  const flows = await Promise.all([submit(f, form, browser), submit(f, form, browser)]);
  assert.deepEqual(flows.map(flow => flow.response.status), [303, 303]);
  assert.notEqual(flows[0].state, flows[1].state);
  // The browser follows only the later answer, but keeps both return cookies.
  for (const flow of [flows[1], flows[0]]) assert.equal((await returnFrom(f, flow)).status, 303);
  for (const flow of flows) assert.equal((await returnFrom(f, flow)).status, 400);
  assert.equal(f.exchangeCalls, 2);
  assert.equal((await submit(f, form, browser)).response.status, 303);
});

test('a repeated submit keeps the Origin, form token, cookie binding, life and attempt limit', async t => {
  const f = fixture();
  t.after(f.close);
  const form = await f.form('/account');
  const browser = jar(form.cookie);
  assert.equal((await submit(f, form, browser)).response.status, 303);
  const other = await f.form('/account');
  for (const headers of [{ Origin: 'https://other.example.test' }, { Origin: 'null' }, { 'Sec-Fetch-Site': 'same-site' }, { Cookie: '' },
    { Cookie: other.cookie }]) assert.equal((await f.start(form, headers)).response.status, 403);
  assert.equal((await f.start({ ...form, csrf: other.csrf })).response.status, 403);
  assert.equal((await f.start({ ...form, returnTo: '/' })).response.status, 403);
  assert.equal(requests(f), 1);
  for (let i = 1; i < 10; i++) assert.equal((await submit(f, form, browser)).response.status, 303);
  assert.equal((await submit(f, form, browser)).response.status, 429);
  f.now += 600;
  assert.equal((await submit(f, form, browser)).response.status, 403);
  assert.equal(requests(f), 10);
});

test('an older start cookie listed first does not block a newer form', async t => {
  const f = fixture();
  t.after(f.close);
  const old = await f.form('/account');
  assert.equal((await f.start(old)).response.status, 303);
  const fresh = await f.form('/account');
  const both = await f.start(fresh, { Cookie: old.cookie + '; ' + fresh.cookie });
  assert.equal(both.response.status, 303);
  assert.equal((await f.start(fresh, { Cookie: old.cookie })).response.status, 403);
});

test('signing out and starting again at Run reaches Run each time', async t => {
  const f = await setup();
  t.after(f.close);
  for (let round = 0; round < 2; round++) {
    const { params } = await f.params();
    const authorize = await f.call('/authorize?' + params);
    assert.equal(authorize.status, 303);
    const login = authorize.headers.get('Location');
    const resume = authorize.headers.get('Set-Cookie').split(';')[0];
    const page = await f.call(login, { headers: { Cookie: resume } });
    const csrf = (await page.text()).match(/name="csrf" value="([^"]+)"/)[1];
    const start = page.headers.getSetCookie().find(s => s.startsWith('__Host-acct_start_')).split(';')[0];
    const form = { cookie: start + '; ' + resume, csrf, returnTo: new URL(login, origin).searchParams.get('return_to') };
    const flow = await f.start(form);
    const done = await returnFrom(f, { ...flow, cookie: flow.cookie + '; ' + resume });
    assert.equal(done.status, 303);
    const session = done.headers.getSetCookie().find(s => s.startsWith('__Host-acct_sid=')).split(';')[0];
    const run = await f.call(form.returnTo, { headers: { Cookie: session + '; ' + resume } });
    assert.equal(run.status, 303);
    assert.ok(run.headers.get('Location').startsWith('https://run.example.test/auth/callback?code='));
    f.db.prepare("UPDATE sessions SET revoked_at=?, revoke_reason='logout' WHERE revoked_at IS NULL").run(f.now);
    f.now += 1;
  }
});

test('a refused login form offers Start again at Run from the stored Run client', async t => {
  const f = await setup();
  t.after(f.close);
  const form = await f.form('/account');
  f.now += 601;
  for (const patch of [{}, { Cookie: '' }]) {
    const response = await f.start(form, { ...html, ...patch });
    assert.equal(response.response.status, 403);
    const text = await response.response.text();
    assert.match(text, /Sign-in did not start/);
    assert.ok(text.includes('href="https://run.example.test/">Start again at Run</a>'));
    assert.ok(text.includes('href="/login"'));
  }
  assert.doesNotMatch(await (await f.start(form)).response.text(), /Run|<a/);
});

test('without a Run client the refused login form only offers a new sign-in', async t => {
  const f = fixture();
  t.after(f.close);
  const form = await f.form('/account');
  f.now += 601;
  const { response } = await f.start(form, html);
  assert.equal(response.status, 403);
  const text = await response.text();
  assert.match(text, /Sign-in did not start/);
  assert.ok(text.includes('href="/login"'));
  assert.doesNotMatch(text, /Start again at Run/);
});
