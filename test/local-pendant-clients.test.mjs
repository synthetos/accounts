import assert from 'node:assert/strict';
import { test } from 'node:test';
import { createRequire } from 'node:module';
import { readFileSync, readdirSync, realpathSync } from 'node:fs';

// Local D1 only, split by Wrangler's own splitter and sent one statement per call, as `d1 execute --file` may.
const loadPinnedWranglerDependency = createRequire(realpathSync('ci/deploy-toolchain/node_modules/wrangler/package.json'));
const { Miniflare, convertV4MiniflareOptions } = loadPinnedWranglerDependency('miniflare');
const { unstable_splitSqlQuery: split } = loadPinnedWranglerDependency('wrangler');

const REGISTER = 'clients/staging.sql';
const ROLLBACK = 'docs/ops/pendant-rollback.sql';

async function databases(t, names) {
  const mf = new Miniflare(convertV4MiniflareOptions({ workers: [{ name: 'd1', modules: true, compatibilityDate: '2026-10-01',
    script: 'export default { fetch() { return new Response(null, { status: 404 }); } };', d1Databases: names }] }));
  t.after(() => mf.dispose());
  const out = {};
  for (const name of names) {
    const db = await mf.getD1Database(name, 'd1');
    for (const file of readdirSync('migrations').filter(f => f.endsWith('.sql')).sort()) {
      await db.batch(split(readFileSync('migrations/' + file, 'utf8')).map(sql => db.prepare(sql)));
    }
    out[name] = db;
  }
  return out;
}
const each = (file) => split(readFileSync(file, 'utf8'));
const rows = async (db, sql) => (await db.prepare(sql).all()).results;
const phones = db => rows(db, `SELECT c.id,c.kind,c.redirect_uris_json,c.secret_hash,p.platform FROM oauth_clients c
  LEFT JOIN public_clients p ON p.client=c.id WHERE c.id LIKE 'run-pendant-%' ORDER BY c.id`);

test('Wrangler splits the registration into four statements and the rollback into eight', () => {
  assert.equal(each(REGISTER).length, 4);
  assert.equal(each(ROLLBACK).length, 8);
});

test('local D1 registers both phone clients statement by statement, again idempotently, and the rollback removes them', { timeout: 60_000 }, async t => {
  const { A } = await databases(t, ['A']);
  const expected = [
    { id: 'run-pendant-android', kind: 'binding', redirect_uris_json: '["https://staging.run.synthetos.com/auth/pendant/android"]', secret_hash: null, platform: 'android' },
    { id: 'run-pendant-ios', kind: 'binding', redirect_uris_json: '["https://staging.run.synthetos.com/auth/pendant/ios"]', secret_hash: null, platform: 'ios' },
  ];
  for (let pass = 0; pass < 2; pass++) {
    for (const sql of each(REGISTER)) await A.prepare(sql).run();
    assert.deepEqual(await phones(A), expected);
  }
  for (const sql of each(ROLLBACK)) await A.prepare(sql).run();
  assert.deepEqual(await phones(A), []);
  assert.deepEqual(await rows(A, 'SELECT * FROM public_clients'), []);
  assert.equal((await rows(A, "SELECT id FROM oauth_clients WHERE id='run'")).length, 1);
});

test('local D1 stops at the public_clients statement when an id is already confidential, leaving no phone client', { timeout: 60_000 }, async t => {
  const { B } = await databases(t, ['B']);
  await B.prepare(`INSERT INTO oauth_clients(id,name,kind,redirect_uris_json,secret_hash)
    VALUES ('run-pendant-ios','Other','confidential','["https://other.example.test/cb"]',?)`).bind('a'.repeat(64)).run();
  const before = await phones(B);
  const statements = each(REGISTER);
  // Keep going after the failure, the harder case: only statement 2 may fail and the rest must change nothing.
  const failed = [];
  for (const [i, sql] of statements.entries()) {
    try { await B.prepare(sql).run(); } catch (error) {
      assert.match(String(error), /ineligible public client/);
      failed.push(i);
    }
  }
  assert.deepEqual(failed, [2]);
  assert.deepEqual(await phones(B), before);
  assert.deepEqual(await rows(B, 'SELECT * FROM public_clients'), []);
});
