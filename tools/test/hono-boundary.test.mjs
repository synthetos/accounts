import { test } from 'node:test';
import assert from 'node:assert/strict';
import { fileURLToPath } from 'node:url';
import ts from 'typescript';
import policy from '../../.dependency-cruiser.cjs';

// Static policy and source checks see the same text for every active mutant.
// Hono 5.0.3: use our own bounded parser and complete response bodies only.
test('the dependency gate excludes Hono validators, streams and runtime adapters', () => {
  const rule = policy.forbidden.find(r => r.name === 'accounts-hono-entrypoints');
  assert.equal(rule?.severity, 'error');
  assert.match('workers/accounts/src/app.ts', new RegExp(rule.from.path));
  const forbidden = new RegExp(rule.to.path);
  const root = 'node_modules/.pnpm/hono@5.0.3/node_modules/hono/dist/';
  for (const path of ['validator/index.js', 'helper/streaming/index.js', 'jsx/streaming.js', 'adapter/cloudflare-workers/index.js']) {
    assert.match(root + path, forbidden);
  }
  for (const path of ['index.js', 'jsx/index.js']) assert.doesNotMatch(root + path, forbidden);
});

function checkModule(node) {
  const specifier = ts.isImportDeclaration(node) || ts.isExportDeclaration(node) ? node.moduleSpecifier
    : ts.isCallExpression(node) && (node.expression.kind === ts.SyntaxKind.ImportKeyword ||
      node.expression.getText() === 'require') ? node.arguments[0] : undefined;
  if (!specifier || !ts.isStringLiteralLike(specifier)) return;
  if (/^(@hono\/|hono\/)/.test(specifier.text)) assert.equal(specifier.text, 'hono/jsx');
}

function checkBody(node, checker) {
  if (!ts.isNewExpression(node) && !ts.isCallExpression(node)) return;
  const result = checker.getTypeAtLocation(node);
  if (result.getSymbol()?.name !== 'Response') return;
  if (ts.isCallExpression(node) && node.expression.getText() !== 'response' && !node.expression.getText().endsWith('.body')) return;
  const body = node.arguments?.[0];
  if (!body) return;
  const type = checker.getTypeAtLocation(body);
  for (const part of type.isUnion() ? type.types : [type]) {
    // The packaged WOFF2 faces are complete, fixed-size buffers, never streams.
    if (ts.isNewExpression(node) && checker.typeToString(part) === 'Uint8Array<ArrayBuffer>') continue;
    assert.ok(part.flags & (ts.TypeFlags.StringLike | ts.TypeFlags.Null | ts.TypeFlags.Undefined),
      'Expected buffered text, static bytes or null in ' + node.getText());
  }
}

test('Accounts imports only Hono core and JSX and constructs buffered responses', () => {
  const root = fileURLToPath(new URL('../../workers/accounts/src/', import.meta.url));
  const files = ts.sys.readDirectory(root, ['.ts']);
  assert.ok(files.length > 0);
  const program = ts.createProgram(files, {
    target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.ESNext, moduleResolution: ts.ModuleResolutionKind.Bundler,
    strict: true, types: [],
  });
  const checker = program.getTypeChecker();
  function visit(node) {
    checkModule(node);
    checkBody(node, checker);
    ts.forEachChild(node, visit);
  }
  for (const file of files) visit(program.getSourceFile(file));
});
