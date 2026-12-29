import assert from 'node:assert/strict';
import { test } from 'node:test';
import { accountPage } from '../src/account-page.ts';
import { Store } from '../src/store.ts';
import { key, keyedHash } from '../src/security.ts';
import { rateLimits } from '../src/middleware/rate.ts';
import { fixture, origin } from './fixture.mjs';

test('session sign-out controls name the country and sign-in time even with identical last use', async () => {
  const sessions = ['US', 'CA'].map((country, i) => ({
    client: 'accounts', id: String(i), device: 'Chrome', country, created: 40 + i, seen: 50,
  }));
  const dashboard = { identities: [], name: 'Alice', roleChanged: false, step_up_at: null, sessions };
  const result = await accountPage(dashboard, 100, { role: 'member', id: '0' }, await key(rateKey, 'HMAC'));
  assert.match(result.body, /aria-label="Sign out of this session[^"]*US[^"]*Signed in 1970-01-01 00:00:40 UTC/);
  assert.match(result.body, /aria-label="Sign out of Accounts on Chrome[^"]*CA[^"]*Signed in 1970-01-01 00:00:41 UTC/);
});

const rateKey = Buffer.alloc(32).toString('base64url');

test('The dashboard names other apps and announces a role change without assuming verification', async () => {
  const dashboard = { identities: [], name: 'Alice', roleChanged: true, step_up_at: null,
    sessions: [{ client: 'forum', id: 'forum-id', seen: 50, created: 45 }] };
  const result = await accountPage(dashboard, 100, { role: 'tester', id: 'current' }, await key(rateKey, 'HMAC'));
  assert.match(result.body, /Sign out of forum/);
  assert.match(result.body, /<p role="status">Your role is now tester\.<\/p>/);
  assert.match(result.body, /Verify with GitHub to change your linked accounts/);
});

test('Login, authorization and account management use separate rate buckets even without an edge IP', async t => {
  const f = fixture();
  t.after(f.close);
  const db = f.env.IDENTITY;
  const charges = t.mock.method(Store.prototype, 'rateLimit', async () => {});
  const secret = await key(rateKey, 'HMAC');
  for (const ip of [undefined, '192.0.2.1']) {
    const headers = ip ? { 'CF-Connecting-IP': ip } : {};
    const limits = rateLimits(new Request(origin, { headers }), db, { store: new Store(db), rateKey, now: 100 });
    await limits.login();
    await limits.authorize();
    await limits.management('session');
    const bucket = ip ?? 'missing-edge-ip';
    const inputs = [bucket, 'authorize:' + bucket, 'management:session'];
    const expected = await Promise.all(inputs.map(async text => [await keyedHash(text, secret), 100]));
    assert.deepEqual(charges.mock.calls.slice(-3).map(call => call.arguments), expected);
  }
});
