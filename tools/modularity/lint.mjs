import { readFileSync, writeFileSync } from 'node:fs';
import { ESLint } from 'eslint';
import { compare, history, inventory, path, rules } from './limits.mjs';

const lint = new ESLint();
const results = await lint.lintFiles(['packages', 'workers', 'tools']);
const current = inventory(results);
const encoded = JSON.stringify(current, null, 2) + '\n';
const baseline = readFileSync(path, 'utf8');
const saved = JSON.parse(baseline);
history(saved);
compare(saved, current);
if (process.argv.includes('--shrink')) writeFileSync(path, encoded);
else if (encoded !== baseline) throw new Error('Remove stale allowances with pnpm lint --shrink.');
const errors = results.flatMap(r => r.messages.filter(m => !rules.has(m.ruleId))
  .map(m => r.filePath + ':' + m.line + ' ' + m.message));
if (errors.length) throw new Error(errors.join('\n'));
