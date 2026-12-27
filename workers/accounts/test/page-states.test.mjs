import assert from 'node:assert/strict';
import { test } from 'node:test';
import { account } from '../src/account.ts';
import { AccountStore } from '../src/account-store.ts';
import { Store } from '../src/store.ts';
import { peoplePage } from '../src/people-page.ts';
import { signInProblem } from '../src/page.ts';
import { browserFallback, formProblem, missingPage } from '../src/recovery.ts';
import { signInRoutes } from '../src/sign-in.ts';
import { fixture, sha, origin, cookie } from './fixture.mjs';

// SHA-256 of the original renderer at 315ec8e. Include whitespace and attribute order.
const expected = {
  "dashboard-admin-100": "e27cca98c19af50d2fe0924b927e3530d9ebecc90206637c07766a30640e6241",
  "dashboard-tester-100": "78bf5e311b7f27699d391313cf85e297998487045ce8b9fe11836cb2c72c6a86",
  "dashboard-moderator-100": "564cf8398ba3a3ab983cbdcdd6b95e885eb799125ceebdf8cbdcdf49e55b6279",
  "dashboard-member-100": "1e97f61ed540322007e0433a8cc089d09fe4e38f0dac5c9a792fec973e18ce56",
  "dashboard-member-0": "228ac6b9cfbc8c3f4cdc811b1fd4b8620090e5f5452263060c6066221fa1a44e",
  "view": "998569e0a874f777f5a85099617853bdd839c25efbe02e8d542ffca35abcaf8e",
  "edit": "6a295da9649064bc0be0de818d8ac0fa30b96344cbf34ce079d89317446e00f0",
  "request_refused": "bb0b1119e8244cb6a73506da0f2dd56afb9e9f8fe5224e1953c3ab3805fd1b77",
  "This GitHub account has not been invited. Accounts are invite-only for now.": "0e36773525f4c279fafb2609e1b007c2136470b6639f6d0c0d63766f64595370",
  "/admin/people/add 403 csrf_denied": "132f6a3b60a7eb091d9c9a6147f41f1392c85a426609920dfa6f4c7e8ee92844",
  "/admin/people/change 403 Access denied.": "d0071cfd5ccbfecf4a10ab0f20c4cd07cd32dffad071a78f988543da8d2292c5",
  "/admin/people/change 409 This changed since you loaded the page. Refresh and try again.": "bb1b4ba05e5e9a913ff9a0fad42fae6c1dcd5ed96f5cbc037d87bf6e6cd88641",
  "/admin/people/add 409 This person already has access, change it in their row.": "64f27e9c321b41bb1d05d789e09cc247851354e09c724ef88d85322a9dfb2660",
  "/admin/people/change 409 The last administrator cannot be removed or demoted.": "a18657b0e5bca199f2757982ddb7a9202142a7eeeb575a5b78301afba62445a2",
  "/admin/people/change 409 No change made. Refresh the people page and try again.": "5834441b17a46d74f7ad2f4c97d2655b128f46e441834a9d269a117146a9a2c8",
  "/login 403 request_refused": "8818e4f49dd26f19e4c32e545cb0559cfbb46d81956ba32fa50cf0b0d07091f7",
  "/account/identities/link 403 step_up_required": "9b556c57fdcfa3fb4b7b78211af2553fa4d1de5dec39f24d11fe34c898d3a38f",
  "/account/identities/unlink 403 step_up_required": "9b556c57fdcfa3fb4b7b78211af2553fa4d1de5dec39f24d11fe34c898d3a38f",
  "/account/sessions/revoke 403 csrf_denied": "e4d98e3d0acb9c1c9f69977b75421479f8e82dfbcd5bd3c2e4a6afd76054a959",
  "/login 429 try_again_later": "0666ecab0c1dfd2feef7e2887866b2680e394dd42d2bc30d207451b5aa1c2dfe",
  "/account 429 try_again_later": "484f9908285afbfb9f67d4414a9c26178d5350588108dadca359d0c87508b92a",
  "/ 503 disabled": "961d18c2612426ab7e777a5c11cb16286a540ea4de7b8a1917bdc4b54988778d",
  "/login 400 request_refused": "71c7b0b2750e14a530fe4eb4ab7013f2906dcdf4c184b946a01bb4a38ff5b1fc",
  "/login 503 sign_in_unavailable": "9c76154196fc2d96e4ae9661832603e42c9e3c1c0f398e303ec33156cd34f369",
  "/account 503 service_unavailable": "b84f2fbda74e0d83ceb70456a941c00ce448333605f23973c6b9b1ed10df7549",
  "local": "911891e1c741e17655f6b54d53b00605fb84f46f25c5f841c71adc786dd74167",
  "https://run.example/": "17bc158fa1939348192f2179a697d01d47a2d71aeb3362d595052a1eefce494d",
  "cancel-/": "6c8add9e4b066234640c2fd9efa1030b20444d445dde2ea9764576d2c0b42033",
  "cancel-/account": "c3cfd91bd95c903afab5fabeedf6ba2c7309ae246f222fcc21f9973d30ca8431",
  "/account/step-up": "6827a003293030b7407f0453b2a9e17f6408fd0588b46ffb6a54f7b076cc7ae8",
  "cancel verification": "5a2c076a37c57b6c1a02fbf8048ec0b03fd5fafda5e33082846bc11d7e041e27",
  "wrong account": "944135d50857e4dd14f453cf1b0c0ac412ed0fe0c1f989400b6743f1731e877f",
  "session ended": "09fc3dde02c3fd1134ec77fe6e4469e0466ab701c817a556f696d56d166af447",
  "/account/delete": "9eb826cd902eff1b98307f0d1af80c07b5acfe8eacb1c35126f2988bed59e04e",
  "/account/export": "9eb826cd902eff1b98307f0d1af80c07b5acfe8eacb1c35126f2988bed59e04e",
  "/account/identities/link": "c142c7d37f45299a7553630cfddf7a93a1fa012bbbef6f9c7d33a0eeb8edb13f"
};
function pin(name, html) {
  assert.ok(html.length > 0);
  assert.equal(sha(html), expected[name], name);
}

const now = 1700000000;
const roles = ['member', 'tester', 'moderator', 'admin'];
const many = {
  identities: Array.from({ length: 4 }, (_, i) => ({
    id: 'id' + i, provider: 'github', login: 'Ada' + i, subject: String(i),
  })),
  sessions: Array.from({ length: 100 }, (_, i) => ({
    id: i ? 'away' + i : 'here', client: i ? 'run' : 'accounts', device: i ? 'Edge & Chrome' : null,
    country: i ? 'GB' : null, created: now - i * 60, seen: now - i,
  })),
};

for (const [role, step, rows] of [
  ['admin', now, many], ['tester', now, many], ['moderator', now - 600, many],
  ['member', null, many], ['member', null, { sessions: [], identities: [] }],
]) {
  const name = 'dashboard-' + role + '-' + rows.sessions.length;
  test(name, async t => {
    const env = { ACCOUNT_ORIGIN: origin, RATE_KEY: 'unused', IDENTITY: { withSession: () => ({}) } };
    t.mock.method(Store.prototype, 'validate', async () => ({ id: 'here', role }));
    t.mock.method(AccountStore.prototype, 'dashboard', async () => ({ name: 'Ada', step_up_at: step, ...rows }));
    const key = await crypto.subtle.importKey('raw', new Uint8Array(32), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
    const request = new Request(origin + '/account', { headers: { Cookie: '__Host-acct_sid=' + 'A'.repeat(43) } });
    const result = await account(request, env, { provider: null, now, formKey: key, stateKey: null, clock: () => now });
    assert.equal(result.status, 200);
    pin(name, result.body);
  });
}

test('People roles, pagination and history', () => {
  const people = Array.from({ length: 26 }, (_, i) => ({
    id: 'usr_' + i, revision: '1', githubId: String(i), login: 'ada' + i, name: 'Ada', role: roles[i % 5] ?? null,
  }));
  const audit = [{ actor: null, login: 'ada', githubId: '1', oldRole: 'admin', newRole: null, reason: 'Left', at: now }];
  for (const csrf of [null, 'token']) {
    pin(csrf ? 'edit' : 'view', peoplePage(people, audit, '', { csrf }));
  }
});

const request = (path, method = 'GET', accept = 'text/html') =>
  new Request(origin + path, { method, headers: { Accept: accept } });
const change = '/admin/people/change';
const add = '/admin/people/add';
const login = '/login';
const link = '/account/identities/link';
const unlink = '/account/identities/unlink';

test('browser notices and form recovery pages', async () => {
  for (const [path, status, reason] of [
    ['/admin/people', 400, 'request_refused'],
    ['/auth/github/callback', 403, 'This GitHub account has not been invited. Accounts are invite-only for now.'],
  ]) pin(reason, signInProblem(path, status, reason));
  for (const [path, status, reason] of [
    [add, 403, 'csrf_denied'], [change, 403, 'Access denied.'],
    [change, 409, 'This changed since you loaded the page. Refresh and try again.'],
    [add, 409, 'This person already has access, change it in their row.'],
    [change, 409, 'The last administrator cannot be removed or demoted.'],
    [change, 409, 'No change made. Refresh the people page and try again.'],
    [login, 403, 'request_refused'], [link, 403, 'step_up_required'], [unlink, 403, 'step_up_required'],
    ['/account/sessions/revoke', 403, 'csrf_denied'],
  ]) {
    const res = formProblem(request(path, 'POST'), path, status, reason);
    assert.equal(res.status, status);
    pin(path + ' ' + status + ' ' + reason, await res.text());
  }
  for (const [path, status, reason] of [
    [login, 429, 'try_again_later'], ['/account', 429, 'try_again_later'],
    ['/', 503, 'disabled'], [login, 400, 'request_refused'],
    [login, 503, 'sign_in_unavailable'], ['/account', 503, 'service_unavailable'],
  ]) {
    const res = browserFallback(request(path, status === 429 ? 'POST' : 'GET'), status, reason);
    assert.equal(res.status, status);
    pin(path + ' ' + status + ' ' + reason, await res.text());
  }
});

test('unrecognized errors, methods and non-browser requests keep their fallback', async () => {
  for (const req of [request(change), request(change, 'POST', 'application/json')]) {
    assert.equal(formProblem(req, change, 403, 'csrf_denied'), null);
  }
  for (const [path, status] of [[change, 409], [change, 403], [login, 400], [login, 403]]) {
    assert.equal(formProblem(request(path, 'POST'), path, status, 'other'), null);
  }
  for (const req of [request('/token'), request('/', 'GET', 'application/json')]) {
    assert.equal(browserFallback(req, 503, 'disabled'), null);
  }
  assert.equal(browserFallback(request('/'), 429, 'try_again_later'), null);
  assert.equal(browserFallback(request('/', 'POST'), 403, 'try_again_later'), null);
  assert.equal(browserFallback(request('/'), 400, 'other'), null);
  assert.equal(await missingPage(request('/missing', 'POST')).text(), 'Not found.');
});

test('expired and cancelled sign-in recovery', async t => {
  for (const home of [null, 'https://run.example/']) {
    const req = request('/login?retry=1&return_to=/authorize/resume/expired');
    const res = await signInRoutes(req, { origin, store: { runHome: async () => home } });
    pin(home ?? 'local', await res.text());
  }
  const f = fixture();
  t.after(f.close);
  for (const path of ['/', '/account']) {
    const flow = await f.start(await f.form(path));
    const res = await f.callback(flow, { error: 'access_denied' });
    assert.equal(res.status, 400);
    pin('cancel-' + path, await res.text());
  }
});

async function signedIn(t) {
  const f = fixture();
  t.after(f.close);
  const sid = cookie(await f.callback(await f.start()), '__Host-acct_sid');
  async function submit(path) {
    const html = await (await f.call('/account', { headers: { Cookie: sid } })).text();
    const csrf = html.split('action="' + path + '"')[1].match(/name="csrf" value="([^"]+)"/)[1];
    return f.call(path, { method: 'POST', body: new URLSearchParams({ csrf }),
      headers: { Cookie: sid, Origin: origin, 'Sec-Fetch-Site': 'same-origin' } });
  }
  async function manage(path) {
    const res = await submit(path);
    assert.equal(res.status, 200);
    const html = await res.text();
    const url = new URL(html.match(/href="(https:\/\/github.com[^"]+)"/)[1].replaceAll('&amp;', '&'));
    f.expectedChallenge = url.searchParams.get('code_challenge');
    // Only the state and PKCE challenge are generated per request.
    pin(path, html.replace(/((?:state|code_challenge)=)[\w-]{43}/g, '$1FIXED'));
    return { state: url.searchParams.get('state'), cookie: sid + '; ' + cookie(res, '__Host-acct_manage') };
  }
  return { f, submit, manage };
}

test('account verification cancellation, mismatch and expired session', async t => {
  const { f, manage } = await signedIn(t);
  const step = '/account/step-up';
  const cancelled = await f.callback(await manage(step), { error: 'access_denied' });
  pin('cancel verification', await cancelled.text());
  const flow = await manage(step);
  f.profile = { id: 67890, login: 'wrong', name: null, avatar_url: null };
  pin('wrong account', await (await f.callback(flow)).text());
  const expired = await f.call('/account/export', { method: 'POST', headers: { Origin: origin } });
  assert.equal(expired.status, 401);
  pin('session ended', await expired.text());
});

test('verified account linking and unavailable actions', async t => {
  const { f, manage, submit } = await signedIn(t);
  assert.equal((await f.callback(await manage('/account/step-up'))).status, 303);
  for (const path of ['/account/delete', '/account/export']) {
    const res = await submit(path);
    assert.equal(res.status, 501);
    pin(path, await res.text());
  }
  await manage(link);
});
