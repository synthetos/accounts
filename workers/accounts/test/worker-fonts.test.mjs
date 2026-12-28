import assert from 'node:assert/strict';
import { test } from 'node:test';
import { registerHooks } from 'node:module';
import { readFileSync } from 'node:fs';
import { fontFile, fontPaths, fontStyles } from '../src/fonts.ts';

test('The font stylesheet separates each weight and missing bindings have no font', () => {
  assert.equal(fontStyles.split('\n').length, 3);
  assert.equal(fontFile(fontPaths[0], undefined), undefined);
  assert.equal(fontFile('/unknown', {}), undefined);
});

test('The Worker serves each bundled font at its own weight', async () => {
  const stub = 'data:text/javascript,' + encodeURIComponent('export class WorkerEntrypoint { constructor(_context, env) { this.env = env; } }');
  const hook = registerHooks({
    resolve(name, context, next) {
      return name === 'cloudflare:workers' ? { url: stub, shortCircuit: true } : next(name, context);
    },
    load(url, context, next) {
      if (!url.endsWith('.woff2')) return next(url, context);
      const bytes = readFileSync(new URL(url));
      return { format: 'module', shortCircuit: true, source: 'export default new Uint8Array([' + bytes.join(',') + ']);' };
    },
  });
  let worker;
  try { worker = (await import('../src/index.ts')).default; }
  finally { hook.deregister(); }
  for (const [i, name] of ['Regular', 'SemiBold', 'Bold'].entries()) {
    const res = await worker.fetch(new Request('https://example.test' + fontPaths[i]));
    assert.equal(res.status, 200);
    const expected = readFileSync(new URL('../fonts/IBMPlexSans-' + name + '-Latin1.woff2', import.meta.url));
    assert.deepEqual(Buffer.from(await res.arrayBuffer()), expected);
  }
});
