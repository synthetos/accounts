import assert from 'node:assert/strict';
import { test } from 'node:test';
import { readFileSync, readdirSync } from 'node:fs';
import { workerRuntime } from './support/worker-runtime.mjs';

test('0009 preserves existing D1 rows and counters and rejects ineligible registrations', async t => {
  const { mf, unstable_splitSqlQuery } = await workerRuntime();
  t.after(() => mf.dispose());
  const db = await mf.getD1Database('IDENTITY','accounts');
  const apply = text => db.batch(unstable_splitSqlQuery(text).map(sql=>db.prepare(sql)));
  const files = readdirSync('migrations').filter(name=>name.endsWith('.sql')).sort();
  for (const name of files.filter(name=>name<'0009')) await apply(readFileSync('migrations/'+name,'utf8'));
  await apply(readFileSync('test/fixtures/identity.sql','utf8'));
  await apply(`INSERT INTO introspection_rate_limits VALUES ('run',1000,17);
    INSERT INTO login_rate_limits VALUES ('fixture',1000,4);
    INSERT INTO sessions(token_hash,id,user_id,client,created_at,last_seen_at,idle_expires_at,abs_expires_at,auth_at)
    VALUES(hex(zeroblob(32)),'old','usr_01ARZ3NDEKTSV4RRFFQ69G5FAV','accounts',1000,1001,1020,1030,1000);
    INSERT INTO oauth_clients(id,name,kind,redirect_uris_json,secret_hash) VALUES
    ('web','Web','confidential','[]',hex(zeroblob(32))),('phone','Phone','binding','[]',NULL)`);
  const rows = async sql => (await db.prepare(sql).all()).results;
  const tables = await rows("SELECT name FROM sqlite_master WHERE type='table' AND name NOT GLOB '_*'");
  const snapshot = async () => Promise.all(tables.map(async ({name}) => {
    const cols = (await rows('PRAGMA table_info('+name+')')).map(c=>c.name);
    return {name,cols,values:await rows('SELECT '+cols.join(',')+' FROM '+name+' ORDER BY rowid')};
  }));
  const before = await snapshot();
  await apply(readFileSync('migrations/0009_public_clients.sql','utf8'));
  for (const {name,cols,values} of before) {
    assert.deepEqual(await rows('SELECT '+cols.join(',')+' FROM '+name+' ORDER BY rowid'),values,name);
  }
  for (const id of ['web','run','accounts']) {
    await assert.rejects(db.prepare("INSERT INTO public_clients VALUES (?,'ios')").bind(id).run(), /ineligible public client/);
  }
  await db.prepare("INSERT INTO public_clients VALUES ('phone','android')").run();
  await assert.rejects(db.prepare("UPDATE oauth_clients SET kind='confidential',secret_hash=hex(zeroblob(32)) WHERE id='phone'").run(),
    /ineligible public client/);
  assert.deepEqual(await rows('PRAGMA foreign_key_check'),[]);
});
