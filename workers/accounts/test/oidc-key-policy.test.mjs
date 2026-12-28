import assert from 'node:assert/strict';
import { test } from 'node:test';
import { oidc } from '../src/oidc.ts';
import { HttpError } from '../src/security.ts';
import { setup } from './oidc-fixture.mjs';
import { origin } from './fixture.mjs';

const unavailable = new HttpError(503, 'service_unavailable');
const keys = f => oidc(new Request(origin + '/jwks'), f.env, f.now, {});

test('Missing keys and incorrectly sized coordinates fail before signing', async t => {
  const f = await setup();
  t.after(f.close);
  const key = JSON.parse(f.env.ID_TOKEN_PRIVATE_JWK);
  delete f.env.ID_TOKEN_PRIVATE_JWK;
  await assert.rejects(keys(f), unavailable);
  for (const patch of [{ x: 'AA' }, { y: 'AA' }, { d: 'AA' }, { d: undefined }]) {
    f.env.ID_TOKEN_PRIVATE_JWK = JSON.stringify({ ...key, ...patch });
    await assert.rejects(keys(f), unavailable);
  }
});

test('Rotation uses nonextractable signing and verification keys and publishes no private fields', async t => {
  const f = await setup();
  t.after(f.close);
  const older = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
  f.env.ID_TOKEN_PREVIOUS_JWKS = JSON.stringify([await crypto.subtle.exportKey('jwk', older.publicKey)]);
  const imports = t.mock.method(crypto.subtle, 'importKey');
  const signs = t.mock.method(crypto.subtle, 'sign');
  const published = await (await keys(f)).json();
  assert.equal(published.keys.length, 2);
  assert.ok(published.keys.every(key => !('d' in key)));
  const policy = imports.mock.calls.map(call => call.arguments.slice(3));
  assert.deepEqual(policy, [[false, ['sign']], [false, ['verify']], [false, ['verify']]]);
  assert.equal(new TextDecoder().decode(signs.mock.calls[0].arguments[2]), 'synthetos-signing-key-check');
});

test('A failed signing check keeps the key set unavailable', async t => {
  const f = await setup();
  t.after(f.close);
  t.mock.method(crypto.subtle, 'verify', async () => false);
  await assert.rejects(keys(f), unavailable);
});
