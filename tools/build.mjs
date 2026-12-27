import { spawnSync } from 'node:child_process';
import { cpSync, existsSync, rmSync } from 'node:fs';
import { resolve } from 'node:path';
import { build } from '../ci/build-toolchain/node_modules/esbuild/lib/main.js';

const output = resolve(process.argv[2] ?? 'dist');
const compiler = resolve(process.argv[3] ?? 'ci/build-toolchain/node_modules/typescript/bin/tsc');
if (output !== resolve('dist')) throw new Error('Build output must be ./dist');
rmSync(output, { recursive: true, force: true });
const result = spawnSync(process.execPath, [compiler, '-p', 'tsconfig.json'], { stdio: 'inherit' });
if (result.status !== 0) process.exit(result.status ?? 1);

// The deploy jobs upload this exact tree with --no-bundle. Each Worker has
// its own self-contained entry. Only the workerd built-in stays external.
await build({
  entryPoints: { index: 'workers/accounts/src/index.ts', 'workers/backup/src/index': 'workers/backup/src/index.ts' },
  outdir: output, bundle: true, format: 'esm', platform: 'neutral', target: 'es2022',
  loader: { '.woff2': 'binary' },
  external: ['cloudflare:workers'], minify: false, sourcemap: false, legalComments: 'inline',
});
cpSync('workers/accounts/wrangler.json', `${output}/wrangler.json`);
if (existsSync('migrations')) cpSync('migrations', `${output}/migrations`, { recursive: true });
if (existsSync('clients')) cpSync('clients', `${output}/clients`, { recursive: true });
