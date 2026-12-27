import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { test } from 'node:test';
import { ESLint } from 'eslint';
import { inventory, path } from '../modularity/limits.mjs';

const cli = resolve('tools/modularity/lint.mjs');
const config = readFileSync('eslint.config.js', 'utf8');
const file = 'workers/example.ts';
const key = file + ' max-params /work#1';
const code = 'export function work(a,b,c,d,e) { return [a,b,c,d,e]; }\n';

function project(t, git = true) {
  const base = resolve('node_modules/.cache');
  mkdirSync(base, { recursive: true });
  const cwd = mkdtempSync(join(base, 'modularity-'));
  t.after(() => rmSync(cwd, { recursive: true, force: true }));
  const put = (name, contents) => {
    mkdirSync(dirname(join(cwd, name)), { recursive: true });
    writeFileSync(join(cwd, name), contents);
  };
  const commit = baseline => {
    put(path, JSON.stringify(baseline, null, 2) + '\n');
    if (!git) return;
    execFileSync('git', ['add', path], { cwd });
    execFileSync('git', ['-c', 'user.name=Test', '-c', 'user.email=test@example.invalid',
      'commit', '-qm', 'baseline'], { cwd });
  };
  if (git) execFileSync('git', ['init', '-q'], { cwd });
  put('package.json', '{"type":"module"}');
  put('eslint.config.js', config);
  put('packages/index.mjs', 'export {};');
  put('workers/index.mjs', 'export {};');
  put('tools/index.mjs', 'export {};');
  put(file, code);
  commit({ [key]: 5 });
  const lint = (...args) => spawnSync(process.execPath, [cli, ...args], {
    cwd, encoding: 'utf8', env: { ...process.env, GIT_CEILING_DIRECTORIES: base },
  });
  return { lint, put, commit, baseline: () => readFileSync(join(cwd, path), 'utf8') };
}

test('the function length limit includes immediately invoked functions', async () => {
  const source = ['(function init() {', ...Array(79).fill('void 0;'), '})();'].join('\n');
  const result = await new ESLint().lintText(source, { filePath: file });
  assert.deepEqual(inventory(result), { [file + ' max-lines-per-function /init#1']: 81 });
});

test('a same-named function in a different class cannot renumber a method', async () => {
  const source = 'class Other { work() {} } class Store { work(a,b,c,d,e) { return [a,b,c,d,e]; } }';
  const result = await new ESLint().lintText(source, { filePath: file });
  assert.deepEqual(inventory(result), { [file + ' max-params /Store/work#1']: 5 });
});

for (const override of [
  "{ files: ['workers/example.ts'], rules: { 'max-params': 'off' } }",
  "{ rules: { complexity: ['error', 16] } }",
  "{ ignores: ['workers/example.ts'] }",
]) {
  test('shrink refuses changed lint policy ' + override, t => {
    const f = project(t);
    const prior = f.baseline();
    f.put('eslint.config.js', config.replace(/\);\s*$/, override + ',\n);'));
    const result = f.lint('--shrink');
    assert.equal(result.status, 1);
    assert.match(result.stderr, /modularity policy/i);
    assert.equal(f.baseline(), prior);
  });
}

test('an archive gets a checkout diagnostic without raw git errors', t => {
  const result = project(t, false).lint();
  assert.equal(result.status, 1);
  assert.match(result.stderr, /Lint requires a full Git checkout/);
  assert.doesNotMatch(result.stderr, /fatal:|Command failed:/);
});

test('committed raises cannot relax the ceiling and reverting them restores lint', t => {
  const f = project(t);
  f.commit({ [key]: 6 });
  assert.match(f.lint().stderr, /New or raised/);
  f.commit({ [key]: 5 });
  const restored = f.lint();
  assert.equal(restored.status, 0, restored.stderr);
  f.commit({});
  f.commit({ [key]: 5 });
  assert.match(f.lint().stderr, /New or raised/);
});

for (const name of ['test/support/extra.ts', 'workers/accounts/src/reports/extra.ts']) {
  test('new violations are rejected in ' + name, t => {
    const f = project(t);
    f.put(name, code);
    const result = f.lint('--shrink');
    assert.equal(result.status, 1);
    assert.ok(result.stderr.includes(name), result.stderr);
  });
}
