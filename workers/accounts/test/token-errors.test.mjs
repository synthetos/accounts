import { test } from 'node:test';
import assert from 'node:assert/strict';
import { setup } from './oidc-fixture.mjs';

function uncached(response) {
  assert.equal(response.headers.get('Cache-Control'), 'no-store');
  assert.equal(response.headers.get('Pragma'), 'no-cache');
}

for (const [field, value, expected] of [
  ['grant_type', 'refresh_token', 'unsupported_grant_type'],
  ['grant_type', '', 'invalid_request'],
  ['code_verifier', '', 'invalid_request'],
  ['code_verifier', 'short', 'invalid_request'],
  ['redirect_uri', '', 'invalid_request'],
  ['code', '', 'invalid_request'],
  ['code', 'unknown', 'invalid_grant'],
  ['code_verifier', 'v'.repeat(43), 'invalid_grant'],
  ['redirect_uri', 'https://forum.example.test/other', 'invalid_grant'],
]) {
  test(`token ${field} (${value || 'empty'}) returns ${expected} and preserves the code`, async () => {
    const f = await setup();
    try {
      const flow = await f.authorize('forum-synthetos');
      const response = await f.forumExchange(flow, { [field]: value });
      assert.equal(response.status, 400);
      assert.deepEqual(await response.json(), { error: expected });
      uncached(response);
      assert.equal((await f.forumExchange(flow)).status, 200);
    } finally { f.close(); }
  });
}

test('successful, repeated and expired exchanges have distinct outcomes and disable caching', async () => {
  const f = await setup();
  try {
    const flow = await f.authorize('forum-synthetos');
    const ok = await f.forumExchange(flow);
    assert.equal(ok.status, 200);
    uncached(ok);
    const repeat = await f.forumExchange(flow);
    const fresh = await f.authorize('forum-synthetos');
    f.now += 60;
    for (const response of [repeat, await f.forumExchange(fresh)]) {
      assert.equal(response.status, 400);
      assert.deepEqual(await response.json(), { error: 'invalid_grant' });
      uncached(response);
    }
  } finally { f.close(); }
});

test('client authentication errors keep the Basic challenge and disable caching', async () => {
  const f = await setup();
  try {
    const response = await f.forumExchange(await f.authorize('forum-synthetos'), {}, { Authorization: '' });
    assert.equal(response.status, 401);
    assert.deepEqual(await response.json(), { error: 'invalid_client' });
    assert.equal(response.headers.get('WWW-Authenticate'), 'Basic realm="accounts"');
    uncached(response);
  } finally { f.close(); }
});
