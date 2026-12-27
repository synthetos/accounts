import assert from 'node:assert/strict';
import { test } from 'node:test';
import { ESLint } from 'eslint';
import { inventory, compare } from '../modularity/limits.mjs';

test('the four limits identify the offending function independently of line numbers', async () => {
  const lint = new ESLint();
  const code = [
    'function work(a,b,c,d,e) {',
    ...Array(16).fill('if (a) b++;'),
    ...Array(64).fill('c++;'),
    '}',
    ...Array(320).fill('// padding'),
  ].join('\n');
  const filePath = 'workers/example.ts';
  const observed = await inventory(await lint.lintText(code, { filePath }));
  assert.deepEqual(observed, {
    'workers/example.ts max-lines file': 402,
    'workers/example.ts max-lines-per-function /work#1': 82,
    'workers/example.ts max-params /work#1': 5,
    'workers/example.ts complexity /work#1': 17,
  });
  const moved = inventory(await lint.lintText('\n' + code, { filePath }));
  assert.throws(() => compare(observed, moved), /max-lines file/);
  compare(moved, observed);
});

test('an allowance cannot move, grow or come back after removal', () => {
  compare({ a: 20, b: 19 }, { a: 18 });
  assert.throws(() => compare({ a: 20 }, { a: 21 }));
  assert.throws(() => compare({ a: 20 }, { b: 20 }));
  assert.throws(() => compare({}, { a: 20 }));
});
