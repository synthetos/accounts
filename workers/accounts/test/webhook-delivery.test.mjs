import assert from 'node:assert/strict';
import { test } from 'node:test';
import { createHmac } from 'node:crypto';
import { githubWebhook } from '../src/github-webhook.ts';
import { HttpError } from '../src/security.ts';
import { origin, sha } from './fixture.mjs';

// This delivery has a digest byte below 16, so its hex encoding needs a leading zero.
const body = JSON.stringify({ action: 'revoked', sender: { id: 123 } });
const secret = 'fixture-webhook-secret-long-enough';
const signature = 'sha256=' + createHmac('sha256', secret).update(body).digest('hex');

function delivery() {
  return new Request(origin + '/webhooks/github', { method: 'POST', body, headers: {
    'Content-Type': 'application/json', 'X-GitHub-Event': 'github_app_authorization',
    'X-GitHub-Delivery': 'delivery-1', 'X-Hub-Signature-256': signature,
  } });
}

test('A signed revocation records a full digest and a delivery ID hash', async t => {
  const store = { revokeFromWebhook: t.mock.fn() };
  const imports = t.mock.method(crypto.subtle, 'importKey');
  assert.equal((await githubWebhook(delivery(), store, secret, 42)).status, 204);
  assert.deepEqual(store.revokeFromWebhook.mock.calls[0].arguments, [sha('delivery-1'), sha(body), '123', 42]);
  assert.equal(imports.mock.calls[0].arguments[3], false);
});

test('A missing media type and malformed signatures fail before reading the body', async () => {
  const missing = delivery();
  missing.headers.delete('Content-Type');
  await assert.rejects(githubWebhook(missing, {}, secret, 42), new HttpError(400, 'request_refused'));
  for (const bad of ['x' + signature, signature + '0']) {
    const req = delivery();
    req.headers.set('X-Hub-Signature-256', bad);
    await assert.rejects(githubWebhook(req, {}, secret, 42), new HttpError(403, 'request_refused'));
    assert.equal(req.bodyUsed, false);
  }
});
