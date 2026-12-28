import assert from 'node:assert/strict';
import { test } from 'node:test';
import { signIdToken, verifyIdToken } from '../../../packages/auth-core/src/jwt.ts';
import { assertFormMutation } from '../../../packages/auth-core/src/requests.ts';
import { key, HttpError, unseal, readBody, returnPath } from '../src/security.ts';
import { origin } from './fixture.mjs';

test('An unrequested nonce is allowed and a short signature is refused before verification', async t => {
  const pair = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign', 'verify']);
  const claims = { iss: origin, sub: 'user', aud: 'run', nonce: 'nonce', iat: 100, exp: 150 };
  const options = { issuer: origin, audience: 'run', kid: 'key', now: 120, maxLifetimeSeconds: 60, clockToleranceSeconds: 0 };
  const token = await signIdToken(claims, pair.privateKey, 'key');
  assert.deepEqual(await verifyIdToken(token, pair.publicKey, options), claims);
  const verify = t.mock.method(crypto.subtle, 'verify');
  const short = token.slice(0, token.lastIndexOf('.') + 1) + 'AA';
  await assert.rejects(verifyIdToken(short, pair.publicKey, options), { code: 'invalid_token' });
  assert.equal(verify.mock.callCount(), 0);
});

test('Short form signatures are rejected before verification', async t => {
  const secret = await key(Buffer.alloc(32).toString('base64url'), 'HMAC');
  const verify = t.mock.method(crypto.subtle, 'verify');
  const req = new Request(origin, { method: 'POST', headers: {
    Origin: origin, 'Content-Type': 'application/x-www-form-urlencoded',
  } });
  await assert.rejects(assertFormMutation(req, origin, secret, 'sid', 'save', '300.AA', 200), { code: 'csrf_denied' });
  assert.equal(verify.mock.callCount(), 0);
});

test('An oversized request cancels the unfinished body stream', async () => {
  let cancelled = false;
  const body = new ReadableStream({
    start(controller) { controller.enqueue(new Uint8Array(10)); },
    cancel() { cancelled = true; },
  });
  await assert.rejects(readBody({ body }, 9), new HttpError(413, 'request_too_large'));
  assert.equal(cancelled, true);
});

test('A return path must start at the root and match the configured origin', () => {
  assert.throws(() => returnPath('other/account', origin), new HttpError(400, 'request_refused'));
  assert.throws(() => returnPath('/account', origin + '/other'), new HttpError(400, 'request_refused'));
});

test('An incorrect key size is a configuration error and a short IV is a bad request', async () => {
  await assert.rejects(key('AA', 'AES-GCM'), new HttpError(503, 'service_unavailable'));
  const secret = await key(Buffer.alloc(32).toString('base64url'), 'AES-GCM');
  await assert.rejects(unseal('AA.AA', secret, 'context'), new HttpError(400, 'request_refused'));
});

test('A sealed value must decode as valid UTF-8', async () => {
  const secret = await key(Buffer.alloc(32).toString('base64url'), 'AES-GCM');
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const bytes = await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: Buffer.from('context') },
    secret, new Uint8Array([255]));
  const sealed = [iv, bytes].map(value => Buffer.from(value).toString('base64url')).join('.');
  await assert.rejects(unseal(sealed, secret, 'context'), TypeError);
});
