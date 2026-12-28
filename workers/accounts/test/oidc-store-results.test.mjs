import { test } from 'node:test';
import assert from 'node:assert/strict';
import { HttpError } from '../src/security.ts';
import { OidcStore } from '../src/oidc-store.ts';

const now = 1700000000;
// Model a missing read or an incomplete batch without changing the database fixture.
function database(changes) {
  const db = {
    reads: 0,
    prepare: sql => ({ bind: (...args) => ({ sql, args, first: async () => { db.reads++; return null; } }) }),
    batch: async () => changes.map(count => ({ meta: { changes: count } })),
  };
  return { withSession: () => db };
}

const issue = store => store.issue('code', 'account', {
  client: 'run', challenge: 'challenge', redirectUri: 'https://run.example.test/callback', nonce: null,
}, now);
const redeem = store => store.redeem({
  codeHash: 'code', challenge: 'challenge', client: 'run', kind: 'binding', secretHash: null,
  redirectUri: 'https://run.example.test/callback', device: 'desktop', shared: false, tokenHash: 'token',
}, now);

for (const changes of [[], [1], [1, 0], [0, 1], [1, 2], [2, 1]]) {
  test('Issuing and redeeming require both writes to change one row each ' + JSON.stringify(changes), async () => {
    const db = database(changes);
    const store = new OidcStore(db);
    await assert.rejects(issue(store), new HttpError(403, 'authorization_refused'));
    await assert.rejects(redeem(store), new HttpError(400, 'invalid_grant'));
    assert.equal(db.withSession().reads, 0);
  });
}

test('A missing session after both writes still refuses the grant', async () => {
  await assert.rejects(redeem(new OidcStore(database([1, 1]))), new HttpError(400, 'invalid_grant'));
});

test('Missing rate and session rows produce the documented errors', async () => {
  const store = new OidcStore(database([]));
  await assert.rejects(store.limitIntrospection('forum', now), new HttpError(429, 'try_again_later'));
  await assert.rejects(store.list('token', 'run', now), new HttpError(401, 'invalid_session'));
  await assert.rejects(store.revoke('token', 'run', false, now), new HttpError(401, 'invalid_session'));
  await assert.rejects(store.requestDeletion('token', 'run', now), new HttpError(403, 'step_up_required'));
});

test('Each deletion links all four writes to its own audit record', async () => {
  const db = database([]);
  const ids = new Set();
  db.withSession().batch = async statements => {
    const id = statements[0].args[0];
    assert.match(id, /^aud_[\w-]{43}$/);
    ids.add(id);
    assert.equal(statements.length, 4);
    for (const s of statements.slice(1)) assert.equal(s.args.at(-1), id);
    return [{ meta: { changes: 1 } }];
  };
  const store = new OidcStore(db);
  await store.requestDeletion('one', 'run', now);
  await store.requestDeletion('two', 'run', now);
  assert.equal(ids.size, 2);
});
