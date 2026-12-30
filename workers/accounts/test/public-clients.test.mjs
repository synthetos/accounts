import assert from 'node:assert/strict';
import { test } from 'node:test';
import { fixture } from './fixture.mjs';
import { OidcStore } from '../src/oidc-store.ts';

function seeded(t) {
  const f = fixture();
  const db = f.db;
  t.after(() => db.close());
  db.exec(`INSERT OR IGNORE INTO oauth_clients(id,name,kind,redirect_uris_json,secret_hash) VALUES
    ('run','Run','binding','[]',NULL),('web','Web','confidential','[]',hex(zeroblob(32))),
    ('phone','Phone','binding','["https://run.example.test/ios"]',NULL),('other','Other','binding','[]',NULL)`);
  return db;
}

test('both writes to the public client table enforce the parent and platform', t => {
  const db = seeded(t);
  const insert = db.prepare('INSERT INTO public_clients VALUES (?,?)');
  insert.run('phone','android');
  for (const id of ['web','run','accounts','unknown']) {
    assert.throws(() => insert.run(id,'ios'), /ineligible public client/);
    assert.throws(() => db.prepare('UPDATE public_clients SET client=?').run(id), /ineligible public client/);
  }
  assert.throws(() => insert.run('other','desktop'), /CHECK/);
  insert.run('other','ios');
  assert.throws(() => db.exec(`UPDATE oauth_clients SET kind='confidential',secret_hash=hex(zeroblob(32))
    WHERE id='phone'`), /ineligible public client/);
  assert.throws(() => db.exec("UPDATE oauth_clients SET kind='confidential' WHERE id='phone'"), /ineligible public client/);
  assert.throws(() => db.exec("UPDATE oauth_clients SET secret_hash=hex(zeroblob(32)) WHERE id='phone'"), /ineligible public client/);
  db.exec("DELETE FROM oauth_clients WHERE id='phone'");
  assert.deepEqual(db.prepare('SELECT client FROM public_clients').all().map(r=>r.client), ['other']);
});

test('deferred foreign keys cannot transfer a registered id to a confidential client', t => {
  const db = seeded(t);
  db.exec("INSERT INTO public_clients VALUES('phone','ios'); BEGIN; PRAGMA defer_foreign_keys=ON");
  assert.throws(() => db.exec(`UPDATE oauth_clients SET id='phone2' WHERE id='phone';
    INSERT INTO oauth_clients(id,name,kind,redirect_uris_json,secret_hash)
    VALUES('phone','Replacement','confidential','[]',hex(zeroblob(32)));
    COMMIT`), /ineligible public client/);
  // The rename itself must fail, even if the next statement would also fail.
  assert.equal(db.prepare("SELECT kind FROM oauth_clients WHERE id='phone'").get()?.kind,'binding');
  db.exec('ROLLBACK');
  assert.deepEqual(db.prepare('PRAGMA foreign_key_check').all(),[]);
});

test('parent inserts cannot replace a registered binding with an ineligible client', t => {
  const db = seeded(t);
  db.exec("INSERT INTO public_clients VALUES('phone','ios')");
  const replace = db.prepare(`INSERT OR REPLACE INTO oauth_clients(id,name,kind,redirect_uris_json,secret_hash)
    VALUES('phone','Replacement',?,'[]',?)`);
  for (const [kind,hash] of [['confidential','0'.repeat(64)],['confidential',null],['binding','0'.repeat(64)]]) {
    assert.throws(()=>replace.run(kind,hash),/ineligible public client/);
  }
  assert.equal(db.prepare("SELECT platform FROM public_clients WHERE client='phone'").get().platform,'ios');
});

test('session deletion removes retired hashes and new rotation fields start empty', t => {
  const db = seeded(t);
  db.exec(`INSERT INTO users(id,display_name,created_at) VALUES('usr_01ARZ3NDEKTSV4RRFFQ69G5FAV','Example',1);
    INSERT INTO sessions(token_hash,id,user_id,client,created_at,last_seen_at,idle_expires_at,abs_expires_at,auth_at)
    VALUES(hex(zeroblob(32)),'s','usr_01ARZ3NDEKTSV4RRFFQ69G5FAV','phone',1,1,2,3,1);
    INSERT INTO refresh_retired VALUES(lower(hex(randomblob(32))),'s',2)`);
  const row = db.prepare('SELECT prev_token_hash,rotated_at,successor_used FROM sessions').get();
  assert.deepEqual({...row},{prev_token_hash:null, rotated_at:null, successor_used:0});
  for (const hash of ['f'.repeat(63),'g'.repeat(64)]) {
    assert.throws(()=>db.prepare('UPDATE sessions SET prev_token_hash=?').run(hash),/CHECK/);
    assert.throws(()=>db.prepare("INSERT INTO refresh_retired VALUES(?,'s',2)").run(hash),/CHECK/);
  }
  assert.throws(()=>db.exec('UPDATE sessions SET rotated_at=0'),/CHECK/);
  assert.throws(()=>db.exec('UPDATE sessions SET successor_used=2'),/CHECK/);
  assert.throws(()=>db.exec('UPDATE refresh_retired SET retired_at=-1'),/CHECK/);
  assert.equal(db.prepare('PRAGMA index_info(refresh_retired_by_session)').get().name,'session_id');
  assert.match(db.prepare("EXPLAIN QUERY PLAN SELECT token_hash FROM refresh_retired WHERE session_id='s'").get().detail,
    /USING INDEX refresh_retired_(by_session|window)/);
  assert.match(db.prepare('EXPLAIN QUERY PLAN SELECT id FROM sessions WHERE prev_token_hash=?').get(null).detail, /INDEX/);
  db.exec("DELETE FROM sessions WHERE id='s'");
  assert.equal(db.prepare('SELECT count(*) n FROM refresh_retired').get().n,0);
});

test('only a registered public binding is returned by the primary lookup', async t => {
  const db = seeded(t);
  db.exec("INSERT INTO public_clients VALUES('phone','ios')");
  const store = new OidcStore({withSession:()=>({
    prepare:sql=>({bind:id=>({first:async()=>db.prepare(sql).get(id) ?? null})}),
  })});
  const callback = 'https://run.example.test/ios';
  assert.equal((await store.publicClient('phone',callback)).platform,'ios');
  for (const id of ['other','web','run','accounts','missing']) assert.equal(await store.publicClient(id,callback),null);
});

test('the worker independently checks the binding even if storage returns an inconsistent row', async () => {
  const base = {id:'phone',kind:'binding',secret_hash:null,platform:'android',redirect_uris_json:'["https://run.example.test/android"]'};
  for (const patch of [{kind:'confidential'},{secret_hash:'invalid'},{id:'run'},{id:'accounts'}]) {
    const row = {...base,...patch};
    const store = new OidcStore({withSession:()=>({prepare:()=>({bind:()=>({first:async()=>row})})})});
    assert.equal(await store.publicClient(row.id,'https://run.example.test/android'),null);
  }
  const mismatch = new OidcStore({withSession:()=>({prepare:()=>({bind:()=>({first:async()=>base})})})});
  assert.equal(await mismatch.publicClient('other','https://run.example.test/android'),null);
});
