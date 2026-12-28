import assert from 'node:assert/strict';
import { test } from 'node:test';
import { confidentialClient } from '../src/client-auth.ts';
import { HttpError } from '../src/security.ts';
import { Store } from '../src/store.ts';
import { origin, sha } from './fixture.mjs';

const auth = value => 'Basic ' + btoa(value);

function authenticate(authorization, client = null) {
  const headers = new Headers({ 'Content-Type': 'application/x-www-form-urlencoded' });
  if (authorization) headers.set('Authorization', authorization);
  return confidentialClient(new Request(origin + '/token', { headers, method: 'POST' }), { client: async () => client });
}

test('Missing, malformed and unknown client credentials return the same refusal', async () => {
  for (const value of [null, 'Basic !!!', auth('id'), auth('id:%'), auth('id:'), auth('id:unknown')]) {
    await assert.rejects(authenticate(value), new HttpError(401, 'invalid_client'));
  }
});

test('Neither client comparison key is exportable', async t => {
  const client = { kind: 'confidential', secret_hash: sha('secret') };
  const imports = t.mock.method(crypto.subtle, 'importKey');
  assert.equal(await authenticate(auth('id:secret'), client), client);
  assert.deepEqual(imports.mock.calls.map(call => call.arguments[3]), [false, false]);
});

function store(row, allowed = '[]') {
  const session = {
    prepare: () => ({ bind: () => ({ first: async () => row, run: async () => {} }) }),
    batch: async () => [],
  };
  return new Store({ withSession: () => session }, allowed);
}

test('Run home needs a registered HTTPS callback', async () => {
  for (const row of [null, { callback: 'bad' }, { callback: 'http://example.test/callback' }]) {
    assert.equal(await store(row).runHome(), null);
  }
});

test('Missing rate and sign-in records have separate refusal codes', async () => {
  const db = store(null);
  await assert.rejects(db.rateLimit('bucket', 42), new HttpError(429, 'try_again_later'));
  await assert.rejects(db.consume('state', 'nonce', origin, 42), new HttpError(400, 'sign_in_refused'));
});

test('Signup is closed by default and sign-in requires a session write', async () => {
  const profile = { subject: '42', login: 'alice', displayName: 'Alice', avatarUrl: null };
  const signIn = db => db.signIn('github', profile, 'token', 42, 42);
  await assert.rejects(signIn(store(null)), { status: 403, message: /not been invited/ });
  await assert.rejects(signIn(store(null, '["42"]')), new HttpError(403, 'sign_in_refused'));
});
