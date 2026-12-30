import assert from 'node:assert/strict';
import { test } from 'node:test';
import { phoneFixture } from './pendant-flow.mjs';
import { PHONES, statements, applyPrefix, usable } from './pendant-sql.mjs';

const REGISTER = 'clients/staging.sql';
const ROLLBACK = 'docs/ops/pendant-rollback.sql';

// Registered phones with live sessions, an unused code, a stray deletion job, and a Run session beside them.
async function registered(t) {
  const f = await phoneFixture(t,null);
  const run = await f.exchange(await f.authorize());
  applyPrefix(f.db,REGISTER);
  f.db.exec("UPDATE roles SET role='tester'");
  for (const [platform] of PHONES) assert.equal((await f.grant(await f.phone(platform))).status,200);
  await f.phone('ios');
  f.db.prepare("INSERT INTO deletion_jobs(user_id,product,next_at) SELECT user_id,'run-pendant-ios',0 FROM sessions LIMIT 1").run();
  const sids = f.db.prepare("SELECT id FROM sessions WHERE client LIKE 'run-pendant-%' ORDER BY id").all().map(r=>r.id);
  assert.equal(sids.length,2);
  // An evicted session still answers the relay, so the rollback must revoke it too.
  f.db.prepare("UPDATE sessions SET revoked_at=created_at,revoke_reason='evicted' WHERE id=?").run(sids[0]);
  assert.equal(await f.rpc().pendantSessionActive(sids[0]),'active');
  return {f,run,sids};
}

const count = (db,sql) => db.prepare(sql).get().n;
function phoneLeft(db) {
  return {
    clients:count(db,"SELECT count(*) n FROM oauth_clients WHERE id LIKE 'run-pendant-%'"),
    public:count(db,'SELECT count(*) n FROM public_clients'),
    sessions:count(db,"SELECT count(*) n FROM sessions WHERE client LIKE 'run-pendant-%'"),
    codes:count(db,"SELECT count(*) n FROM auth_codes WHERE client LIKE 'run-pendant-%'"),
    jobs:count(db,"SELECT count(*) n FROM deletion_jobs WHERE product LIKE 'run-pendant-%'"),
  };
}
const none = {clients:0,public:0,sessions:0,codes:0,jobs:0};
const kept = db => [
  db.prepare("SELECT * FROM oauth_clients WHERE id NOT LIKE 'run-pendant-%' ORDER BY id").all().map(r=>({...r})),
  db.prepare("SELECT * FROM sessions WHERE client NOT LIKE 'run-pendant-%' ORDER BY id").all().map(r=>({...r})),
];

test('the rollback removes every phone row, keeps everything else, and leaves no deletion job for the phones',async t=>{
  const {f,run,sids} = await registered(t);
  const before = kept(f.db);
  applyPrefix(f.db,ROLLBACK);
  assert.deepEqual(phoneLeft(f.db),none);
  assert.deepEqual(kept(f.db),before);
  assert.deepEqual(f.db.prepare('PRAGMA foreign_key_check').all(),[]);
  const audited = f.db.prepare("SELECT session_id FROM security_audit WHERE event='session.pendant_rollback' ORDER BY session_id").all();
  assert.deepEqual(audited.map(r=>r.session_id),[...sids].sort());
  applyPrefix(f.db,ROLLBACK);
  assert.equal(count(f.db,"SELECT count(*) n FROM security_audit WHERE event='session.pendant_rollback'"),2);
  assert.deepEqual(kept(f.db),before);
  f.db.prepare('UPDATE sessions SET step_up_at=? WHERE id=?').run(f.now,run.session.id);
  await f.rpc().requestDeletion(run.sessionToken);
  assert.deepEqual(f.db.prepare('SELECT product FROM deletion_jobs ORDER BY product').all().map(r=>r.product),['forum-synthetos','run']);
});

test('after each rollback statement no phone can start a sign-in, and from the second on their sessions are revoked',async t=>{
  const total = statements(ROLLBACK).length;
  assert.equal(total,8); // the same split as Wrangler's (test/local-pendant-clients.test.mjs)
  for (let k=1; k<=total; k++) {
    const {f,sids} = await registered(t);
    applyPrefix(f.db,ROLLBACK,k);
    for (const [platform,id] of PHONES) assert.equal(await usable(f,platform,id),false,'after statement '+k+' '+id);
    if (k>=2) for (const sid of sids) assert.equal(await f.rpc().pendantSessionActive(sid),'revoked','after statement '+k);
    // Stopped after statement k, then run again from the start: still one record per session.
    applyPrefix(f.db,ROLLBACK);
    assert.deepEqual(phoneLeft(f.db),none);
    assert.equal(count(f.db,"SELECT count(*) n FROM security_audit WHERE event='session.pendant_rollback'"),2,'after statement '+k);
  }
});

test('the rollback leaves a confidential client that happens to use a phone id alone',async t=>{
  const f = await phoneFixture(t,null);
  f.db.exec("UPDATE oauth_clients SET id='run-pendant-ios' WHERE id='forum-synthetos'");
  const before = f.db.prepare("SELECT * FROM oauth_clients WHERE id='run-pendant-ios'").get();
  applyPrefix(f.db,ROLLBACK);
  assert.deepEqual(f.db.prepare("SELECT * FROM oauth_clients WHERE id='run-pendant-ios'").get(),before);
});
