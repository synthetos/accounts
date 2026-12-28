import assert from 'node:assert/strict';
import { test } from 'node:test';
import { GitHubProvider, ProviderError } from '../../../packages/idp/src/index.ts';

const provider = response => new GitHubProvider({
  clientId: 'client', clientSecret: 'secret', redirectUri: 'https://example.test/auth/github/callback',
  fetch: async () => response,
});
const profile = { login: 'alice', id: 42, name: 'Alice' };

test('Provider responses without a successful status or a body are refused before reading', async () => {
  const failure = Response.json(profile, { status: 500 });
  await assert.rejects(provider(failure).profile('token'), ProviderError);
  assert.equal(failure.bodyUsed, false);
  await assert.rejects(provider(new Response(null)).profile('token'), ProviderError);
});

test('An oversized provider response cancels the stream', async () => {
  let cancelled = false;
  const response = new Response(new ReadableStream({
    start(controller) { controller.enqueue(new Uint8Array(65537)); },
    cancel() { cancelled = true; },
  }));
  await assert.rejects(provider(response).profile('token'), ProviderError);
  assert.equal(cancelled, true);
});

test('A profile name cannot be an array or contain malformed UTF-8', async () => {
  const bytes = Buffer.from(JSON.stringify(profile));
  bytes[bytes.indexOf('Alice')] = 255;
  for (const response of [new Response(bytes), Response.json({ ...profile, name: ['Alice'] })]) {
    await assert.rejects(provider(response).profile('token'), ProviderError);
  }
});
