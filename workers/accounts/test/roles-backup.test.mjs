import { test } from 'node:test';
import assert from 'node:assert/strict';
import { DatabaseSync } from 'node:sqlite';
import { adminFixture } from './roles-fixture.mjs';
import { emptyDatabase } from '../../../tools/backups/backup.mjs';
import { dumpDatabase } from '../../backup/src/dump.ts';
import { restoreScratch } from '../../backup/src/restore.ts';
import { splitSql } from '../../backup/src/sql.ts';
import { restoreStatement } from '../../backup/src/statement.ts';
import { phoneFixture } from './pendant-flow.mjs';
import { sha } from './fixture.mjs';

function adapter(db) {
  const prepare = (sql, args = []) => ({
    bind: (...values) => prepare(sql, values),
    all: async () => ({ success: true, results: db.prepare(sql).all(...args.map(v => v instanceof ArrayBuffer ? new Uint8Array(v) : v)) }),
  });
  return { prepare, batch: async statements => {
    db.exec('BEGIN');
    try { const result = []; for (const statement of statements) result.push(await statement.all()); db.exec('COMMIT'); return result; }
    catch (error) { db.exec('ROLLBACK'); throw error; }
  } };
}

test('scheduled export restores phone hash retirement and rolls back duplicate retirement', async t => {
  const f = await phoneFixture(t);
  const grant = await (await f.grant(await f.phone())).json();
  const dump = await dumpDatabase(adapter(f.db));
  const target = new DatabaseSync(':memory:');
  t.after(() => target.close());
  target.exec('PRAGMA foreign_keys=ON');
  const db = adapter(target);
  await db.batch(splitSql(dump.sql).map(sql => restoreStatement(db,sql)));
  const original = sha(grant.refresh_token);
  const change = target.prepare('UPDATE sessions SET token_hash=?,last_seen_at=? WHERE token_hash=?');
  assert.equal(change.run(original,f.now+1,original).changes,1);
  const count = () => target.prepare('SELECT count(*) n FROM refresh_retired').get().n;
  assert.equal(count(),0);
  const next = sha('fixture replacement');
  assert.equal(change.run(next,f.now+2,original).changes,1);
  assert.equal(target.prepare('SELECT retired_at FROM refresh_retired WHERE token_hash=?').get(original).retired_at,f.now+2);
  target.prepare('INSERT INTO refresh_retired SELECT token_hash,id,last_seen_at FROM sessions WHERE token_hash=?').run(next);
  assert.throws(() => change.run(sha('collision test'),f.now+3,next), /UNIQUE constraint failed: refresh_retired/);
  assert.ok(target.prepare('SELECT id FROM sessions WHERE token_hash=?').get(next));
});

test('whole-database restore cleanup removes last-admin guards before deleting tables', async () => {
  const f = await adminFixture(); try {
    await emptyDatabase({ query: async (_database, sql) => sql.startsWith('SELECT') ? f.db.prepare(sql).all() : (f.db.exec('BEGIN; ' + sql + ' COMMIT;'), []) }, { id: 'scratch' });
    assert.equal(f.db.prepare("SELECT count(*) n FROM sqlite_schema WHERE type='table'").get().n, 0);
  } finally { f.close(); }
});

test('scheduled backup restores roles, audit and guard triggers and empties scratch without changing the live admin', async () => {
  const f = await adminFixture(); const target = new DatabaseSync(':memory:'); target.exec('PRAGMA foreign_keys=ON');
  try {
    const dump = await dumpDatabase(adapter(f.db));
    assert.equal(dump.counts.roles, 1); assert.equal(dump.counts.role_audit, 1);
    await restoreScratch(adapter(target), dump.sql, dump.counts);
    assert.equal(target.prepare("SELECT count(*) n FROM sqlite_schema WHERE type='table'").get().n, 0);
    assert.equal(f.db.prepare('SELECT role FROM roles').get().role, 'admin');
    assert.throws(() => f.db.exec('DELETE FROM roles'), /last_admin/);
  } finally { target.close(); f.close(); }
});
