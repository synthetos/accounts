import assert from 'node:assert/strict';
import { test } from 'node:test';
import { account } from '../src/account.ts';
import { AccountStore } from '../src/account-store.ts';
import { HttpError } from '../src/security.ts';
import { origin } from './fixture.mjs';
import { setup } from './oidc-fixture.mjs';
import { adminFixture } from './roles-fixture.mjs';

async function signedIn(t) {
  const f = await setup();
  t.after(f.close);
  return (path, method = 'GET', forms = {}, cookie = f.accountCookie) =>
    account(new Request(origin + path, { method, headers: { Cookie: cookie } }), f.env, { now: f.now, ...forms }, {});
}

test('Account requests require the store, origin and rate key, but unrelated paths pass through', async t => {
  const f = await setup();
  t.after(f.close);
  assert.equal(await account(new Request(origin + '/accounting'), {}, {}, {}), null);
  for (const key of ['IDENTITY', 'ACCOUNT_ORIGIN', 'RATE_KEY']) {
    await assert.rejects(account(new Request(origin + '/account'), { ...f.env, [key]: undefined }, {}, {}),
      new HttpError(503, 'service_unavailable'));
  }
});

test('The role change receipt belongs on the account page only', async t => {
  const f = await adminFixture();
  t.after(f.close);
  await f.add('admin');
  const saved = await f.change('12345', 'member');
  const path = saved.headers.get('Location');
  assert.match(await (await f.admin(path)).text(), /Your role is now member/);
  assert.doesNotMatch(await (await f.admin(path.replace('/account', '/'))).text(), /Your role is now/);
});

test('Unknown actions and unsupported methods give the same plain error', async t => {
  const visit = await signedIn(t);
  for (const [path, method] of [['/account/missing', 'GET'], ['/account/missing', 'POST'], ['/account/delete', 'PUT']]) {
    assert.deepEqual(await visit(path, method), { body: 'Not found.', status: 404 });
  }
});

test('Revocation binds verification to the entire session name up to 100 characters', async t => {
  const visit = await signedIn(t);
  const actions = [];
  const stop = new Error('verification stopped');
  const submit = session => visit('/account/sessions/revoke', 'POST', {
    read: async () => new URLSearchParams({ session }),
    verify: async (_, action) => { actions.push(action); throw stop; },
  });
  const longest = 'x'.repeat(100);
  await assert.rejects(submit(longest), stop);
  for (const value of [longest + 'x', 'a b', 'a\u0001b']) {
    await assert.rejects(submit(value), new HttpError(400, 'request_refused'));
  }
  assert.deepEqual(actions, ['revoke:' + longest]);
});

test('Step-up refuses duplicate form keys and fields belonging to another action', async t => {
  const visit = await signedIn(t);
  for (const body of ['csrf=a&csrf=b', 'csrf=a&identity=b', 'csrf=a&session=b', 'csrf=a&Stryker+was+here=b']) {
    await assert.rejects(visit('/account/step-up', 'POST', {
      read: async () => new URLSearchParams(body),
      verify: () => assert.fail('invalid fields reached verification'),
    }), new HttpError(400, 'request_refused'));
  }
});

test('An account verification callback needs both cookies before consuming the flow', async t => {
  const visit = await signedIn(t);
  t.mock.method(AccountStore.prototype, 'peek', async () => ({}));
  const consume = t.mock.method(AccountStore.prototype, 'consume', () => assert.fail('flow consumed'));
  for (const cookie of ['__Host-acct_manage=' + 'a'.repeat(43), undefined]) {
    await assert.rejects(visit('/auth/github/callback?state=' + 'a'.repeat(43), 'GET', {}, cookie),
      new HttpError(403, 'verification_refused'));
  }
  assert.equal(consume.mock.callCount(), 0);
});

test('Unlinking another identity keeps an active session cookie', async t => {
  const visit = await signedIn(t);
  t.mock.method(AccountStore.prototype, 'requireFresh', async () => {});
  const unlink = t.mock.method(AccountStore.prototype, 'unlink', async () => {});
  const result = await visit('/account/identities/unlink', 'POST', {
    read: async () => new URLSearchParams({ identity: 'other' }),
    verify: async (_, action) => assert.equal(action, 'unlink:other'),
  });
  assert.equal(unlink.mock.calls[0].arguments[1], 'other');
  assert.deepEqual(result, { body: null, status: 303, headers: { Location: '/account' } });
});
