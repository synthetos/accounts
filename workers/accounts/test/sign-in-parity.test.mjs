import { test } from 'node:test';
import assert from 'node:assert/strict';
import { fixture, sha } from './fixture.mjs';

test('login HTML matches the original renderer for both signup modes', async () => {
  const f = fixture();
  try {
    for (const [open, digest] of [
      ['false', '3ba3b4f8c536618e6e3581acede753b1e695411d9f8aafba348bc326990b5d4c'],
      ['true', '870b627eecb99e7cdef6223829f3a1f6c0890391f5c25b0343ab75803fab9ebc'],
    ]) {
      f.env.OPEN_SIGNUP = open;
      const response = await f.call('/login?return_to=/account');
      assert.equal(response.status, 200);
      // Preserve the fixed expiry and every byte except the nonce-dependent MAC.
      const html = await response.text();
      assert.equal(sha(html.replace(/(name="csrf" value="\d+\.)[\w-]{43}"/, '$1MAC"')), digest);
    }
  } finally { f.close(); }
});

test('login rejects a quoted return path without reflecting it', async () => {
  const f = fixture();
  try {
    const path = '/account" data-probe="untrusted';
    const response = await f.call('/login?return_to=' + encodeURIComponent(path));
    assert.equal(response.status, 400);
    assert.doesNotMatch(await response.text(), /data-probe/);
  } finally { f.close(); }
});
