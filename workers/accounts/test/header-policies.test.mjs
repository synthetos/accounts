import assert from 'node:assert/strict';
import { test } from 'node:test';
import { createApp } from '../src/app.ts';
import { fontPaths } from '../src/fonts.ts';
import { responseHeaders, secureHeaders } from '../src/middleware/headers.ts';
import { origin } from './fixture.mjs';

function complete() {
  const headers = new Headers();
  secureHeaders(headers, true, true);
  return headers;
}

async function apply(headers) {
  const res = new Response(null, { headers });
  const writes = [];
  const context = {
    res,
    header(name, value) {
      writes.push(name);
      res.headers.set(name, value);
    },
  };
  await responseHeaders(context, async () => {});
  return { writes, headers: res.headers };
}

test('A complete form response needs no header writes', async () => {
  const original = complete();
  const { writes, headers } = await apply(original);
  assert.deepEqual(writes, []);
  assert.deepEqual([...headers], [...original]);
});

test('A partial policy is repaired even if most of its headers already match', async () => {
  for (const name of ['Referrer-Policy', 'Content-Security-Policy', 'X-Frame-Options']) {
    const original = complete();
    original.delete(name);
    const { headers } = await apply(original);
    assert.equal(headers.get('X-Frame-Options'), 'DENY');
    assert.match(headers.get('Content-Security-Policy'), /default-src 'none'/);
    assert.equal(headers.get('Referrer-Policy'), name === 'X-Frame-Options' ? 'same-origin' : 'no-referrer');
  }
});

test('Repairing one missing header leaves matching security headers untouched', async t => {
  const headers = complete();
  headers.delete('X-Frame-Options');
  const res = new Response(null, { headers });
  const set = t.mock.method(res.headers, 'set');
  await responseHeaders({ res, header: (name, value) => res.headers.set(name, value) }, async () => {});
  assert.deepEqual(set.mock.calls.map(call => call.arguments), [['Cache-Control', 'no-store'], ['X-Frame-Options', 'DENY']]);
});

test('Public font files keep their content type, bytes and immutable cache policy', async () => {
  const bytes = new Uint8Array([119, 79, 70, 50]);
  const app = createApp({ fonts: { 400: bytes } });
  const get = path => app.fetch(new Request(origin + path));
  const found = await get(fontPaths[0]);
  assert.equal(found.status, 200);
  assert.equal(found.headers.get('Content-Type'), 'font/woff2');
  assert.equal(found.headers.get('Cache-Control'), 'public, max-age=31536000, immutable');
  assert.deepEqual(new Uint8Array(await found.arrayBuffer()), bytes);
  const missing = await get(fontPaths[1]);
  assert.equal(missing.status, 503);
  assert.equal(missing.headers.get('Cache-Control'), 'no-store');
});

test('A failed font response is never cached as a successful download', async () => {
  const res = new Response(null, { status: 404, headers: { 'Content-Type': 'font/woff2' } });
  await responseHeaders({ res, header: (name, value) => res.headers.set(name, value) }, async () => {});
  assert.equal(res.headers.get('Cache-Control'), 'no-store');
});
