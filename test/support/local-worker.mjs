import { createRequire } from 'node:module';
import { realpathSync } from 'node:fs';
import { resolve, join } from 'node:path';
import { execFileSync } from 'node:child_process';

// Use the isolated Wrangler toolchain. Only the browser fixture accepts a prebuilt artifact.
export function localWorker(artifact) {
  const root = resolve(artifact ?? 'dist');
  if (!artifact) execFileSync(process.execPath, ['tools/build.mjs']);
  const require = createRequire(realpathSync('ci/deploy-toolchain/node_modules/wrangler/package.json'));
  const { Miniflare, convertV4MiniflareOptions, Response: RuntimeResponse } = require('miniflare');
  const { unstable_splitSqlQuery } = require('wrangler');
  const modules = [{ type: 'ESModule', path: join(root, 'index.js') }];
  return { root, modules, origin: 'https://accounts.example.test',
    Miniflare, convertV4MiniflareOptions, RuntimeResponse, unstable_splitSqlQuery };
}
