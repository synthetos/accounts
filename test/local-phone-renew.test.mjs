import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync } from 'node:fs';
import { workerRuntime } from './support/worker-runtime.mjs';
import { PhoneRenewals } from '../workers/accounts/src/pendant-renew.ts';
import { hashToken, randomToken } from '../packages/auth-core/src/index.ts';
import { dumpDatabase } from '../workers/backup/src/dump.ts';
import { splitSql } from '../workers/backup/src/sql.ts';
import { restoreStatement } from '../workers/backup/src/statement.ts';

async function checkRestoredGrace(t,source,client,token) {
  const dump = await dumpDatabase(source);
  const {mf} = await workerRuntime();
  t.after(()=>mf.dispose());
  const db = await mf.getD1Database('IDENTITY','accounts');
  await db.batch(splitSql(dump.sql).map(sql=>restoreStatement(db,sql)));
  const read = () => db.prepare("SELECT * FROM sessions WHERE id='phone'").first();
  const before = await read();
  await db.prepare("UPDATE sessions SET last_seen_at=11 WHERE id='phone'").run();
  assert.equal((await db.prepare('SELECT count(*) n FROM refresh_retired').first()).n,2);
  const result = await new PhoneRenewals(db).renew(client,token,30);
  const after = await read();
  assert.equal(after.token_hash,await hashToken(result.refresh));
  assert.equal(after.prev_token_hash,await hashToken(token));
  assert.equal(after.rotated_at,10);
  const retired = await db.prepare('SELECT retired_at FROM refresh_retired WHERE token_hash=?')
    .bind(before.token_hash).first();
  assert.equal(retired?.retired_at,30);
}

async function checkFullBudget(db,user,client) {
  const first = randomToken();
  await db.prepare(`INSERT INTO sessions(token_hash,id,user_id,client,created_at,last_seen_at,idle_expires_at,abs_expires_at,auth_at)
    VALUES(?,'budget',?,?,1,1,4000,5000,1)`).bind(await hashToken(first),user,client).run();
  const sessions = new PhoneRenewals(db);
  let current = first;
  for(let i=0;i<9;i++) current = (await sessions.renew(client,current,10+i*60)).refresh;
  for(let i=0;i<20;i++) {
    const now = 550+i*60;
    if (!i) current = (await sessions.renew(client,current,now)).refresh;
    else await assert.rejects(sessions.renew(client,current,now),/invalid_grant/);
    await assert.rejects(sessions.renew(client,first,now),/invalid_grant/);
    const row = await db.prepare("SELECT * FROM sessions WHERE id='budget'").first();
    assert.equal(row.revoke_reason,'refresh_reuse');
    assert.equal(row.revoked_at,550);
    assert.equal(row.token_hash,await hashToken(current));
  }
  assert.equal((await db.prepare("SELECT count(*) n FROM security_audit WHERE session_id='budget' AND event='session.refresh_reuse'").first()).n,1);
}

test('local D1 serializes concurrent phone renewals and records the replaced hashes',async t=>{
  const {mf,unstable_splitSqlQuery} = await workerRuntime();
  t.after(()=>mf.dispose());
  const db = await mf.getD1Database('IDENTITY','accounts');
  const apply = text => db.batch(unstable_splitSqlQuery(text).map(sql=>db.prepare(sql)));
  for (const name of readdirSync('migrations').filter(s=>s.endsWith('.sql')).sort()) {
    await apply(readFileSync('migrations/'+name,'utf8'));
  }
  await apply(readFileSync('test/fixtures/identity.sql','utf8'));
  await apply(readFileSync('test/fixtures/pendant/staging.sql','utf8'));
  const token = randomToken();
  const client = 'run-pendant-ios';
  const user = 'usr_01ARZ3NDEKTSV4RRFFQ69G5FAV';
  await db.prepare("INSERT INTO roles(user_id,role,granted_at) VALUES (?,'tester',1)").bind(user).run();
  await db.prepare(`INSERT INTO sessions(token_hash,id,user_id,client,created_at,last_seen_at,idle_expires_at,abs_expires_at,auth_at)
    VALUES(?,'phone',?,?,1,1,1000,2000,1)`).bind(await hashToken(token),user,client).run();
  const rotate = now=>new PhoneRenewals(db).renew(client,token,now);
  const pair = await Promise.all([rotate(10),rotate(10)]);
  assert.notEqual(pair[0].refresh,pair[1].refresh);
  const row = await db.prepare("SELECT * FROM sessions WHERE id='phone'").first();
  assert.equal(row.prev_token_hash,await hashToken(token));
  assert.ok((await Promise.all(pair.map(r=>hashToken(r.refresh)))).includes(row.token_hash));
  assert.equal((await db.prepare('SELECT COUNT(*) n FROM refresh_retired').first()).n,2);
  await checkRestoredGrace(t,db,client,token);
  await assert.rejects(rotate(71),/invalid_grant/);
  assert.equal((await db.prepare('SELECT COUNT(*) n FROM refresh_retired').first()).n,2);
  assert.equal((await db.prepare("SELECT token_hash FROM sessions WHERE id='phone'").first()).token_hash,row.token_hash);
  assert.equal((await db.prepare("SELECT revoke_reason FROM sessions WHERE id='phone'").first()).revoke_reason,'refresh_reuse');
  await checkFullBudget(db,user,client);
});
