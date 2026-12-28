import assert from 'node:assert/strict';
import { test } from 'node:test';
import { oidc, exchangeRun, tokenHash } from '../src/oidc.ts';
import { OidcStore } from '../src/oidc-store.ts';
import { HttpError } from '../src/security.ts';
import { setup, runRedirect, forumRedirect } from './oidc-fixture.mjs';
import { origin } from './fixture.mjs';

async function client(t) {
  const f = await setup();
  t.after(f.close);
  return f;
}

const request = (f, path, method = 'GET', guards = {}) =>
  oidc(new Request(origin + path, { method, headers: { Cookie: f.accountCookie } }), f.env, f.now, guards);

test('The protocol handler leaves unsupported methods and paths to the next route', async t => {
  const f = await client(t);
  for (const path of ['/.well-known/openid-configuration', '/jwks', '/authorize', '/authorize/resume/abc']) {
    assert.equal(await request(f, path, 'POST'), null);
  }
  for (const path of ['/token', '/introspect', '/authorize/resume', '/elsewhere']) {
    assert.equal(await request(f, path), null);
  }
  assert.equal(await request(f, '/elsewhere', 'POST'), null);
});

test('Authorization needs both the state key and the rate key before handling parameters', async t => {
  const f = await client(t);
  for (const key of ['RATE_KEY', 'OAUTH_STATE_KEY']) {
    const env = { ...f.env, [key]: undefined };
    await assert.rejects(request({ ...f, env }, '/authorize'), new HttpError(503, 'service_unavailable'));
  }
});

test('Unknown clients and unregistered return addresses are refused locally', async t => {
  const f = await client(t);
  for (const [key, value] of [['client_id', 'unknown'], ['redirect_uri', runRedirect + '/other']]) {
    const { params } = await f.params();
    params.set(key, value);
    await assert.rejects(request(f, '/authorize?' + params), new HttpError(400, 'request_refused'));
  }
  const { params } = await f.params('forum-synthetos');
  t.mock.method(OidcStore.prototype, 'client', async () => ({
    id: 'forum-synthetos', kind: 'confidential', redirect_uris_json: JSON.stringify(forumRedirect),
  }));
  await assert.rejects(request(f, '/authorize?' + params), new HttpError(400, 'request_refused'));
});

test('Duplicate nonces are refused before looking up the client', async t => {
  const f = await client(t);
  const { params } = await f.params();
  params.append('nonce', 'second');
  const lookup = t.mock.method(OidcStore.prototype, 'client');
  await assert.rejects(request(f, '/authorize?' + params), new HttpError(400, 'request_refused'));
  assert.equal(lookup.mock.callCount(), 0);
});

test('A short malformed challenge is refused before decoding', async t => {
  const f = await client(t);
  const { params } = await f.params();
  params.set('code_challenge', '!');
  await assert.rejects(request(f, '/authorize?' + params), new HttpError(400, 'request_refused'));
});

test('Direct authorization leaves any continuation cookie alone', async t => {
  const f = await client(t);
  const { response } = await f.authorize();
  assert.equal(response.headers.has('Set-Cookie'), false);
});

test('Run requires a context object, a nonempty string device ID and a registered client', async t => {
  const f = await client(t);
  const flow = await f.authorize();
  const run = context => exchangeRun(f.env, flow.code, flow.pkce.verifier, context, f.now);
  const valid = { deviceRecordId: 'device', redirectUri: runRedirect };
  for (const value of [null, { ...valid, extra: true }, { ...valid, deviceRecordId: '' }, { ...valid, deviceRecordId: ['device'] }]) {
    await assert.rejects(run(value), new HttpError(400, 'request_refused'));
  }
  await assert.rejects(tokenHash(null), new HttpError(400, 'request_refused'));
  await assert.rejects(tokenHash('!'.repeat(43)), { name: 'AuthError', code: 'invalid_input' });
  t.mock.method(OidcStore.prototype, 'client', async () => null);
  await assert.rejects(run(valid), new HttpError(503, 'service_unavailable'));
});

test('Run rejects a wrong redirect or short code without mapping it to a confidential grant error', async t => {
  const f = await client(t);
  for (const redirectUri of [forumRedirect, runRedirect]) {
    await assert.rejects(exchangeRun(f.env, 'short', 'verifier', { deviceRecordId: 'device', redirectUri }, f.now),
      new HttpError(400, 'request_refused'));
  }
});

function post(f, path, body) {
  const req = new Request(origin + path, { method: 'POST', headers: {
    'Content-Type': 'application/x-www-form-urlencoded',
    Authorization: 'Basic ' + btoa('forum-synthetos:forum-secret'),
  } });
  return oidc(req, f.env, f.now, { body: async () => body, rate: { introspect: async () => {} } });
}

test('A duplicate hint is refused and a malformed token stays inactive even with a matching lookup', async t => {
  const f = await client(t);
  await assert.rejects(post(f, '/introspect', 'token=bad&token_type_hint=a&token_type_hint=b'),
    new HttpError(400, 'request_refused'));
  const lookup = t.mock.method(OidcStore.prototype, 'introspect', async () => ({ identities_json: '[]', role: 'member' }));
  assert.deepEqual(await (await post(f, '/introspect', 'token=bad')).json(), { active: false });
  assert.equal(lookup.mock.callCount(), 1);
});

test('Duplicate code fields are refused before choosing a grant type', async t => {
  const f = await client(t);
  await assert.rejects(post(f, '/token', 'grant_type=other&code=a&code=b'), new HttpError(400, 'request_refused'));
});

test('A confidential client gets invalid_grant for malformed codes but service errors propagate', async t => {
  const f = await client(t);
  const flow = await f.params('forum-synthetos');
  for (const code of ['short', '!'.repeat(43)]) {
    const body = new URLSearchParams({ code, code_verifier: flow.pkce.verifier, grant_type: 'authorization_code', redirect_uri: forumRedirect });
    await assert.rejects(post(f, '/token', body.toString()), new HttpError(400, 'invalid_grant'));
  }
  const failure = new Error('digest service unavailable');
  const digest = crypto.subtle.digest.bind(crypto.subtle);
  const code = 'A'.repeat(43);
  t.mock.method(crypto.subtle, 'digest', async (algorithm, data) => {
    if (new TextDecoder().decode(data) === code) throw failure;
    return digest(algorithm, data);
  });
  const body = new URLSearchParams({ code, code_verifier: flow.pkce.verifier, grant_type: 'authorization_code', redirect_uri: forumRedirect });
  await assert.rejects(post(f, '/token', body.toString()), failure);
});
