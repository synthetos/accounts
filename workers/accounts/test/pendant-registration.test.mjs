import assert from 'node:assert/strict';
import { test } from 'node:test';
import { readFileSync } from 'node:fs';
import { OidcStore } from '../src/oidc-store.ts';
import { setup } from './oidc-fixture.mjs';

// Staging registers the phone clients (pendant-staging-clients.test.mjs). Production does not yet.
test('production deploy registers no phone client yet',async t=>{
  const f = await setup();
  t.after(f.close);
  const sql = readFileSync('clients/production.sql','utf8');
  assert.doesNotMatch(sql,/pendant|public_clients/);
  f.db.exec(sql);
  assert.equal(f.db.prepare('SELECT count(*) n FROM public_clients').get().n,0);
  assert.equal(f.db.prepare("SELECT count(*) n FROM oauth_clients WHERE id LIKE 'run-pendant-%'").get().n,0);
});

for (const [env, host] of [['production','run.synthetos.com'], ['staging','staging.run.synthetos.com']]) {
  test(env + ' fixture registers exactly two public clients with one exact HTTPS callback each', async t => {
    const f = await setup();
    t.after(f.close);
    const store = new OidcStore(f.env.IDENTITY);
    const sql = readFileSync('test/fixtures/pendant/'+env+'.sql','utf8');
    assert.ok(!sql.includes(env === 'production' ? 'staging.run.' : 'https://run.synthetos.com'));
    for (let pass=0; pass<2; pass++) {
      f.db.exec(sql);
      assert.equal(f.db.prepare('SELECT count(*) AS n FROM public_clients').get().n,2);
      for (const platform of ['android','ios']) {
        const id = 'run-pendant-'+platform;
        const callback = 'https://'+host+'/auth/pendant/'+platform;
        const row = await store.publicClient(id,callback);
        assert.equal(row?.platform,platform);
        assert.deepEqual(JSON.parse(row.redirect_uris_json),[callback]);
        assert.equal(await store.client(id),null);
        for (const bad of [callback+'extra',callback+'?x',callback.slice(0,-1)]) {
          assert.equal(await store.publicClient(id,bad),null);
        }
        const set = f.db.prepare('UPDATE oauth_clients SET redirect_uris_json=? WHERE id=?');
        set.run(JSON.stringify([callback,callback+'/more']),id);
        assert.equal(await store.publicClient(id,callback),null);
        const http = callback.replace('https:', 'http:');
        set.run(JSON.stringify([http]),id);
        assert.equal(await store.publicClient(id,http),null);
      }
    }
  });
}

test('registration cannot change a confidential client into a public binding',async t=>{
  const f = await setup();
  t.after(f.close);
  f.db.exec("UPDATE oauth_clients SET id='run-pendant-android' WHERE id='forum-synthetos'");
  assert.throws(()=>f.db.exec(readFileSync('test/fixtures/pendant/staging.sql','utf8')),/ineligible public client/);
  assert.equal(f.db.prepare("SELECT kind FROM oauth_clients WHERE id='run-pendant-android'").get().kind,'confidential');
});

test('only Run and confidential products receive deletion jobs with both phone clients registered', async t => {
  const f = await setup();
  t.after(f.close);
  const result = await f.exchange(await f.authorize());
  f.db.exec(readFileSync('test/fixtures/pendant/production.sql','utf8'));
  assert.equal(f.db.prepare('SELECT count(*) n FROM public_clients').get().n,2);
  f.db.prepare('UPDATE sessions SET step_up_at=? WHERE id=?').run(f.now,result.session.id);
  await f.rpc().requestDeletion(result.sessionToken);
  const jobs = f.db.prepare('SELECT product FROM deletion_jobs ORDER BY product').all();
  assert.deepEqual(jobs.map(r=>r.product),['forum-synthetos','run']);
});
