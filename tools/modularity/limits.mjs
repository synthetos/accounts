import { execFileSync } from 'node:child_process';
import { relative } from 'node:path';
import ts from 'typescript';

export const path = 'tools/modularity/baseline.json';
export const rules = new Set(['max-lines', 'max-lines-per-function', 'max-params', 'complexity']);

function label(fn, source) {
  if (fn.name) return fn.name.getText(source);
  const parent = fn.parent;
  if (ts.isVariableDeclaration(parent) || ts.isPropertyAssignment(parent)) return parent.name.getText(source);
  if (ts.isCallExpression(parent)) {
    const title = parent.arguments[0];
    return parent.expression.getText(source) + (title && ts.isStringLiteralLike(title) ? '(' + title.text + ')' : '');
  }
  return ts.SyntaxKind[fn.kind];
}

// Index by lexical parent and occurrence, so blank lines never transfer an allowance.
function identities(source) {
  const spans = [];
  function visit(node, prefix, counts) {
    if (ts.isFunctionLike(node) && node.body) {
      const name = prefix + '/' + label(node, source);
      const index = (counts.get(name) ?? 0) + 1;
      counts.set(name, index);
      prefix = name + '#' + index;
      spans.push({ start: node.getStart(source), end: node.end, prefix });
      counts = new Map();
    }
    if (ts.isClassDeclaration(node)) prefix += '/' + node.name?.text;
    ts.forEachChild(node, child => visit(child, prefix, counts));
  }
  visit(source, '', new Map());
  return spans;
}

function measurement(rule, message) {
  const pattern = {
    complexity: /complexity of (\d+)/,
    'max-params': /\((\d+)\)/,
    'max-lines': /\((\d+)\)/,
    'max-lines-per-function': /\((\d+)\)/,
  }[rule];
  const match = message.match(pattern);
  if (!match) throw new Error('Unknown ESLint diagnostic ' + message);
  return Number(match[1]);
}

export function inventory(results) {
  const entries = {};
  for (const result of results) {
    const limits = result.messages.filter(m => rules.has(m.ruleId));
    if (!limits.length) continue;
    const file = relative(process.cwd(), result.filePath).replaceAll('\\', '/');
    const source = ts.createSourceFile(file, result.source, ts.ScriptTarget.Latest, true);
    const spans = identities(source);
    for (const m of limits) {
      const at = source.getPositionOfLineAndCharacter(m.line - 1, m.column - 1);
      const fn = m.ruleId === 'max-lines' ? 'file' : spans.findLast(s => s.start <= at && at < s.end)?.prefix;
      if (!fn) throw new Error('Cannot identify function in ' + file + ' line ' + m.line);
      const key = file + ' ' + m.ruleId + ' ' + fn;
      if (Object.hasOwn(entries, key)) throw new Error('Duplicate modularity key ' + key);
      entries[key] = measurement(m.ruleId, m.message);
    }
  }
  return Object.fromEntries(Object.entries(entries).sort(([a], [b]) => a < b ? -1 : a > b ? 1 : 0));
}

export function compare(previous, current) {
  for (const [name, count] of Object.entries(current)) {
    if (!Number.isSafeInteger(count) || count < 1 || !Object.hasOwn(previous, name) || count > previous[name]) {
      throw new Error('New or raised modularity allowance ' + name + ' = ' + count);
    }
  }
}

function git(...args) {
  return execFileSync('git', args, { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] }).trim();
}

function checkCheckout() {
  let shallow;
  try {
    shallow = git('rev-parse', '--is-shallow-repository');
  } catch {
    throw new Error('Lint requires a full Git checkout.');
  }
  if (shallow !== 'false') throw new Error('Lint requires full Git history.');
}

// Keep the lowest committed allowance. A temporary raise cannot increase it,
// and reverting that raise leaves the branch usable. Removal is permanent.
export function history(current) {
  checkCheckout();
  const commits = git('log', '--first-parent', '--reverse', '--format=%H', '--', path);
  let floor;
  for (const sha of commits.split('\n').filter(Boolean)) {
    const snapshot = JSON.parse(git('show', sha + ':' + path));
    if (!floor) {
      floor = snapshot;
      continue;
    }
    for (const name of Object.keys(floor)) {
      if (!Object.hasOwn(snapshot, name)) delete floor[name];
      else if (Number.isSafeInteger(snapshot[name]) && snapshot[name] > 0) {
        floor[name] = Math.min(floor[name], snapshot[name]);
      }
    }
  }
  if (floor) compare(floor, current);
}
