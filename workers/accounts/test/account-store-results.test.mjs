import { test } from 'node:test';
import assert from 'node:assert/strict';
import { HttpError } from '../src/security.ts';
import { AccountStore } from '../src/account-store.ts';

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

const flow = { session_id: 'session', created_at: now, purpose: 'step_up' };
const link = store => store.finishLink('hash', { ...flow, purpose: 'link' }, 'github', { subject: '123', login: 'alice' }, now);
const step = store => store.finishStepUp('hash', flow, 'github', '123', now);

test('Missing account and verification rows produce distinct errors', async () => {
  const store = new AccountStore(database([]));
  await assert.rejects(store.dashboard('hash', now), new HttpError(401, 'invalid_session'));
  await assert.rejects(store.consume('hash', 'state', 'nonce', now), new HttpError(403, 'verification_refused'));
});

for (const changes of [[], [0, 1], [2, 1]]) {
  test('No account change without one matching record ' + JSON.stringify(changes), async () => {
    const db = database(changes);
    const store = new AccountStore(db);
    await assert.rejects(store.revoke('hash', null, now), new HttpError(403, 'action_refused'));
    await assert.rejects(step(store), new HttpError(403, 'verification_refused'));
    await assert.rejects(link(store), new HttpError(403, 'link_refused'));
    assert.equal(db.withSession().reads, 0);
    await assert.rejects(store.unlink('hash', 'id', now), new HttpError(403, 'unlink_refused'));
  });
}

for (const changes of [[1], [1, 0], [1, 2]]) {
  test('Verification needs one successful second write ' + JSON.stringify(changes), async () => {
    const store = new AccountStore(database(changes));
    await assert.rejects(store.start('hash', 'state', 'nonce', 'encrypted', 'link', now), new HttpError(403, 'action_refused'));
    assert.equal(await step(store), false);
  });
}

test('A link needs the audit record even when the batch reports success', async () => {
  await assert.rejects(link(new AccountStore(database([1, 1]))), new HttpError(403, 'link_refused'));
});
