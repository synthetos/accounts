import assert from 'node:assert/strict';
import { test } from 'node:test';
import { signInRoutes } from '../src/sign-in.ts';
import { HttpError } from '../src/security.ts';
import { origin, sha } from './fixture.mjs';

const forms = { now: 100, token: async () => 'csrf' };
const destination = 'https://run.example.test/callback';
const login = origin + '/login?return_to=/authorize/resume/key';
const nonce = Buffer.alloc(32, 1).toString('base64url');

test('A Run heading needs one matching registered callback and the Run client', async () => {
  for (const [client, callbacks] of [
    ['other', [destination]], ['run', [destination, 'other']], ['run', { 0: destination, length: 1 }],
  ]) {
    const request = new Request(login, { headers: { Cookie: '__Host-acct_authorize_' + sha('key') + '=' + nonce } });
    const store = { peekResume: async () => ({ runCallbacks: JSON.stringify(callbacks) }) };
    const decrypt = async () => new URLSearchParams({ client_id: client, redirect_uri: destination }).toString();
    const res = await signInRoutes(request, store, forms, { origin, decrypt });
    assert.match(await res.text(), /<h2>Sign in to Synthetos<\/h2>/);
  }
});

test('Without a callback registration the login page does not decrypt the continuation', async t => {
  const decrypt = t.mock.fn();
  const request = new Request(login, { headers: { Cookie: '__Host-acct_authorize_' + sha('key') + '=' + nonce } });
  const store = { peekResume: async () => ({ request_enc: 'sealed', runCallbacks: null }) };
  const res = await signInRoutes(request, store, forms, { origin, decrypt });
  assert.equal(res.status, 200);
  assert.equal(decrypt.mock.callCount(), 0);
});

test('An expired retry link returns an HTML page', async () => {
  const res = await signInRoutes(new Request(login + '&retry=1'), { runHome: async () => null }, forms, { origin });
  assert.equal(res.status, 400);
  assert.match(res.headers.get('Content-Type'), /text\/html/);
  assert.match(await res.text(), /This sign-in link is unavailable/);
});

test('Unknown provider errors do not consume a login and unrelated paths pass through', async t => {
  const consume = t.mock.fn();
  const request = new Request(origin + '/auth/github/callback?error=other&state=' + nonce,
    { headers: { Cookie: '__Host-acct_oauth=' + nonce } });
  await assert.rejects(signInRoutes(request, { consume }, forms, { origin }), new HttpError(400, 'request_refused'));
  assert.equal(consume.mock.callCount(), 0);
  assert.equal(await signInRoutes(new Request(origin + '/other'), {}, forms, { origin }), null);
});
