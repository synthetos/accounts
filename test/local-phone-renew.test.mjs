import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync } from 'node:fs';
import { workerRuntime } from './support/worker-runtime.mjs';
import { PhoneRenewals } from '../workers/accounts/src/pendant-renew.ts';
import { hashToken, randomToken } from '../packages/auth-core/src/index.ts';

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
  await assert.rejects(rotate(71),/invalid_grant/);
  assert.equal((await db.prepare("SELECT revoke_reason FROM sessions WHERE id='phone'").first()).revoke_reason,'refresh_reuse');
});
