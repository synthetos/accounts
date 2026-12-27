import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { test } from 'node:test';
import { account } from '../src/account.ts';
import { AccountStore } from '../src/account-store.ts';
import { Store } from '../src/store.ts';

const now = 1700000000;
const origin = 'https://accounts.example.test';

// Fixed inputs keep even the signed form fields deterministic.
async function render(t, path, name = 'Ada') {
  const env = { ACCOUNT_ORIGIN: origin, RATE_KEY: 'unused', IDENTITY: { withSession: () => ({}) } };
  t.mock.method(Store.prototype, 'validate', async () => ({ id: 'here', role: 'admin' }));
  t.mock.method(AccountStore.prototype, 'dashboard', async () => ({
    name, step_up_at: now,
    identities: [{ id: 'one', provider: 'github', login: name, subject: '42' }],
    sessions: [
      { id: 'here', client: 'accounts', device: null, country: null, created: now, seen: now },
      { id: 'away', client: 'run', device: name, country: 'US', created: now - 60, seen: now },
    ],
  }));
  const formKey = await crypto.subtle.importKey('raw', new Uint8Array(32), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  const request = new Request(origin + path, { headers: { Cookie: '__Host-acct_sid=' + 'A'.repeat(43) } });
  const response = await account(request, env, { provider: null, now, formKey, stateKey: null, clock: () => now });
  assert.equal(response.status, 200);
  assert.equal(response.html, true);
  assert.equal(response.form, true);
  return response.body;
}

for (const [path, digest] of [
  ['/account', '752a11541509faf4614c80aabbddd4b1f8463bfc77459e0edce4d58a98d1ce3a'],
  ['/account/sessions/confirm', '15eb223beba68c9d6981a3ecd065b8cf1636e31d2738bac6949262699c33f1c2'],
]) {
  test(`preserves rendered HTML for ${path}`, async t => {
    assert.equal(createHash('sha256').update(await render(t, path)).digest('hex'), digest);
  });
}

test('account escapes synthetic text and attribute values exactly once', async t => {
  const html = await render(t, '/account', `<A&B>"'`);
  const escaped = '&lt;A&amp;B&gt;&quot;&#39;';
  assert.ok(html.includes(`<strong>${escaped}</strong>`));
  assert.ok(html.includes(`>Unlink ${escaped}</button>`));
  assert.ok(html.includes(`aria-label="Sign out of Run on ${escaped}. Last used `));
});
