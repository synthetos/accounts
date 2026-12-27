import { readdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { isDeepStrictEqual } from 'node:util';
import { ESLint } from 'eslint';
import { compare, history, inventory, path, rules } from './limits.mjs';

// Independent of eslint.config.js so a new ignore or a path-specific override
// cannot make --shrink silently retire an allowance.
const expected = {
  complexity: [2, 15],
  'max-params': [2, 4],
  'max-lines-per-function': [2, { max: 80, IIFEs: true }],
  'max-lines': [2, 400],
};
const generated = new Set(['.git', 'node_modules', 'dist', '.stryker-tmp', '.wrangler']);

function* sources(dir = '.') {
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const file = join(dir, entry.name);
    if (entry.isDirectory()) {
      if (!generated.has(entry.name) && file !== 'reports') yield* sources(file);
    } else if (entry.isFile() && /\.(?:[cm]?[jt]s|tsx)$/.test(file)) {
      yield file;
    }
  }
}

async function checkPolicy(lint) {
  for (const file of sources()) {
    const config = await lint.calculateConfigForFile(file);
    if (!config) throw new Error('Ignored file under modularity policy: ' + file);
    if (!config.linterOptions.noInlineConfig) throw new Error('Inline overrides violate modularity policy: ' + file);
    for (const rule of rules) {
      if (!isDeepStrictEqual(config.rules[rule], expected[rule])) {
        throw new Error('Changed modularity policy for ' + rule + ' in ' + file);
      }
    }
  }
}

async function main() {
  const baseline = readFileSync(path, 'utf8');
  const saved = JSON.parse(baseline);
  history(saved);
  const lint = new ESLint();
  await checkPolicy(lint);
  const results = await lint.lintFiles(['.']);
  const errors = results.flatMap(r => r.messages.filter(m => !rules.has(m.ruleId))
    .map(m => r.filePath + ':' + m.line + ' ' + m.message));
  if (errors.length) throw new Error(errors.join('\n'));
  const current = inventory(results);
  compare(saved, current);
  const encoded = JSON.stringify(current, null, 2) + '\n';
  if (process.argv.includes('--shrink')) writeFileSync(path, encoded);
  else if (encoded !== baseline) throw new Error('Remove stale allowances with pnpm lint --shrink.');
}

main().catch(error => {
  console.error(error.message);
  process.exitCode = 1;
});
