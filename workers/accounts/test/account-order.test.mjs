import assert from 'node:assert/strict';
import { test } from 'node:test';
import { GitHubProvider } from '../../../packages/idp/src/index.ts';
import { AccountStore } from '../src/account-store.ts';
import { Store } from '../src/store.ts';
import { cookie, fixture, origin } from './fixture.mjs';

async function signedIn(t) {
  const f = fixture();
  t.after(() => f.close());
  const sid = cookie(await f.callback(await f.start()), '__Host-acct_sid');
  const page = await (await f.call('/account', { headers: { Cookie: sid } })).text();
  const calls = [];
  function trace(proto, name) {
    const original = proto[name];
    t.mock.method(proto, name, function (...args) {
      calls.push(name);
      return original.apply(this, args);
    });
  }
  for (const name of ['validate', 'rateLimit']) trace(Store.prototype, name);
  for (const name of ['requireFresh', 'start', 'peek', 'consume', 'finishStepUp', 'finishLink']) trace(AccountStore.prototype, name);
  for (const name of ['authorizeUrl', 'exchange', 'profile']) trace(GitHubProvider.prototype, name);
  function post(path, token) {
    const form = page.split(`action="${path}"`)[1].split('</form>')[0];
    const csrf = token ?? form.match(/name="csrf" value="([^"]+)"/)[1];
    return f.call(path, { method: 'POST', headers: { Cookie: sid, Origin: origin, 'Sec-Fetch-Site': 'same-origin' },
      body: new URLSearchParams({ csrf }) });
  }
  return { f, sid, calls, post };
}

test('two Verify tabs both finish with current browser cookies', async t => {
  const { f, sid, post } = await signedIn(t);
  async function begin() {
    const start = await post('/account/step-up');
    const href = (await start.text()).match(/href="(https:\/\/github.com[^"]+)"/)[1];
    const params = new URL(href.replaceAll('&amp;', '&')).searchParams;
    return { params, pair: cookie(start, '__Host-acct_manage') };
  }
  const tabs = [await begin(), await begin()];
  const pairs = new Map(tabs.map(({ pair }) => [pair.split('=')[0], pair]));
  for (const { params, pair } of tabs) {
    f.expectedChallenge = params.get('code_challenge');
    const cookie = [sid, ...pairs.values()].join('; ');
    const result = await f.callback({ state: params.get('state'), cookie });
    assert.equal(result.status, 303);
    assert.ok(result.headers.get('Set-Cookie').startsWith(pair.split('=')[0] + '=;'));
    pairs.delete(pair.split('=')[0]);
  }
});

test('link checks the form before freshness and never starts verification on refusal', async t => {
  const { calls, post } = await signedIn(t);
  const path = '/account/identities/link';
  assert.ok((await post(path, 'invalid')).status >= 400);
  assert.deepEqual(calls.splice(0), ['validate']);
  assert.equal((await post(path)).status, 403);
  assert.deepEqual(calls, ['validate', 'requireFresh']);
});

test('step-up persists state before authorization and consumes it before exchange and profile', async t => {
  const { f, sid, calls, post } = await signedIn(t);
  const start = await post('/account/step-up');
  assert.equal(start.status, 200);
  assert.deepEqual(calls.splice(0), ['validate', 'rateLimit', 'start', 'authorizeUrl']);
  const href = (await start.text()).match(/href="(https:\/\/github.com[^"]+)"/)[1];
  const params = new URL(href.replaceAll('&amp;', '&')).searchParams;
  f.expectedChallenge = params.get('code_challenge');
  const flow = { state: params.get('state'), cookie: `${sid}; ${cookie(start, '__Host-acct_manage')}` };
  assert.equal((await f.callback(flow)).status, 303);
  assert.deepEqual(calls.splice(0), ['peek', 'consume', 'exchange', 'profile', 'finishStepUp']);
  assert.equal((await f.callback(flow)).status, 403);
  assert.deepEqual(calls, ['peek', 'consume']);
});
