import assert from 'node:assert/strict';
import { test } from 'node:test';
import { OidcStore } from '../src/oidc-store.ts';
import { phoneFixture } from './pendant-flow.mjs';
import { PHONES, stagingCallback, statements, applyPrefix, applyEach, phoneRows, usable } from './pendant-sql.mjs';

const FILE = 'clients/staging.sql';
// The run statement as it stood before the phone clients were added (05c12f9).
const RUN_STATEMENT = `INSERT INTO oauth_clients(id,name,kind,redirect_uris_json,secret_hash)
VALUES ('run','Synthetos Run','binding','["https://staging.run.synthetos.com/auth/callback"]',NULL)
ON CONFLICT(id) DO UPDATE SET name=excluded.name,kind=excluded.kind,
  redirect_uris_json=excluded.redirect_uris_json,secret_hash=NULL`;

const fresh = t => phoneFixture(t,null);
const others = db => db.prepare("SELECT * FROM oauth_clients WHERE id NOT LIKE 'run-pendant-%' ORDER BY id").all().map(r=>({...r}));

test('staging registers both phone clients together, each with its own platform and one exact HTTPS callback',async t=>{
  const f = await fresh(t);
  applyPrefix(f.db,FILE);
  const store = new OidcStore(f.env.IDENTITY);
  assert.deepEqual(phoneRows(f.db).map(r=>[r.id,r.kind,r.secret_hash,r.platform,r.redirect_uris_json]),
    PHONES.map(([platform,id])=>[id,'binding',null,platform,JSON.stringify([stagingCallback(platform)])]));
  for (const [platform,id] of PHONES) {
    assert.equal((await store.publicClient(id,stagingCallback(platform)))?.platform,platform);
    assert.equal(await store.client(id),null);
    assert.equal(await usable(f,platform,id),true);
  }
  assert.ok(!statements(FILE).join('\n').includes('https://run.synthetos.com'));
});

test('no statement boundary leaves one phone client usable without the other',async t=>{
  const count = statements(FILE).length;
  assert.equal(count,4); // the same split as Wrangler's (test/local-pendant-clients.test.mjs)
  for (let k=0; k<=count; k++) {
    const f = await fresh(t);
    applyPrefix(f.db,FILE,k);
    for (const [platform,id] of PHONES) assert.equal(await usable(f,platform,id),k===count,'after statement '+k+' '+id);
  }
});

test('running the file again keeps both phone clients usable after every statement and changes nothing',async t=>{
  const count = statements(FILE).length;
  for (let k=0; k<=count; k++) {
    const f = await fresh(t);
    applyPrefix(f.db,FILE);
    const before = [phoneRows(f.db),others(f.db)];
    applyPrefix(f.db,FILE,k);
    for (const [platform,id] of PHONES) assert.equal(await usable(f,platform,id),true,'rerun statement '+k+' '+id);
    assert.deepEqual([phoneRows(f.db),others(f.db)],before);
  }
});

for (const [, taken] of PHONES) {
  for (const mode of ['stops at the failure','continues past it']) {
    test('with '+taken+' already a confidential client the file fails and no phone client is usable when the deploy '+mode,async t=>{
      const f = await fresh(t);
      f.db.exec(`UPDATE oauth_clients SET id='${taken}' WHERE id='forum-synthetos'`);
      const before = phoneRows(f.db);
      if (mode === 'stops at the failure') assert.throws(()=>applyPrefix(f.db,FILE),/ineligible public client/);
      else {
        const errors = applyEach(f.db,FILE);
        assert.equal(errors.length,1);
        assert.match(String(errors[0]),/ineligible public client/);
      }
      // Checked over both ids: the taken one is untouched and the other was never inserted.
      assert.deepEqual(phoneRows(f.db),before);
      assert.equal(f.db.prepare('SELECT count(*) n FROM public_clients').get().n,0);
      for (const [platform,id] of PHONES) assert.equal(await usable(f,platform,id),false,id);
    });
  }
}

test('a failed registration never gives callbacks to an older binding row that is not a public client',async t=>{
  const f = await fresh(t);
  f.db.exec("UPDATE oauth_clients SET id='run-pendant-android' WHERE id='forum-synthetos'");
  f.db.exec("INSERT INTO oauth_clients(id,name,kind,redirect_uris_json) VALUES ('run-pendant-ios','Older','binding','[]')");
  const before = phoneRows(f.db);
  assert.equal(applyEach(f.db,FILE).length,1);
  assert.deepEqual(phoneRows(f.db),before);
  for (const [platform,id] of PHONES) assert.equal(await usable(f,platform,id),false,id);
});

test('the run statement is unchanged, so the run row is the same as before',async t=>{
  assert.equal(statements(FILE)[0],RUN_STATEMENT);
  const before = await fresh(t);
  before.db.exec(RUN_STATEMENT);
  const after = await fresh(t);
  applyPrefix(after.db,FILE);
  assert.deepEqual(others(after.db),others(before.db));
});
