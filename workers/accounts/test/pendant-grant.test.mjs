import assert from 'node:assert/strict';
import { test } from 'node:test';
import { sha } from './fixture.mjs';
import { claims, phoneFixture } from './pendant-flow.mjs';
import { OidcStore } from '../src/oidc-store.ts';

test('an inconsistent lookup never reaches redemption',async t=>{
  const f = await phoneFixture(t);
  const flow = await f.phone();
  const redeem = t.mock.method(OidcStore.prototype,'redeem');
  for (const patch of [{kind:'confidential'},{secret_hash:'invalid'}]) {
    const lookup = t.mock.method(OidcStore.prototype,'publicClient',async()=>({
      id:'run-pendant-android',platform:'android',kind:'binding',secret_hash:null,...patch,
    }));
    assert.equal((await f.grant(flow)).status,401);
    assert.equal(redeem.mock.callCount(),0);
    lookup.mock.restore();
  }
});

test('one public code creates a bounded phone session and cannot be reused',async t=>{
  const f = await phoneFixture(t);
  const flow = await f.phone();
  const result = await f.grant(flow,{}, {Cookie:'__Host-acct_sid=ignored'});
  assert.equal(result.status,200);
  assert.equal(result.headers.get('Cache-Control'),'no-store');
  assert.equal(result.headers.get('Pragma'),'no-cache');
  const data = await result.json();
  assert.deepEqual(Object.keys(data).sort(),['access_token','expires_in','id_token','refresh_token','scope','token_type']);
  assert.equal(data.scope,'openid run.pendant');
  assert.equal(data.token_type,'Bearer');
  assert.equal(data.expires_in,300);
  assert.equal(Buffer.from(data.refresh_token,'base64url').length,32);
  const id = claims(data.id_token);
  const access = claims(data.access_token);
  assert.equal(id.nonce,flow.params.get('nonce'));
  assert.equal(id.aud,'run-pendant-android');
  assert.equal(id.exp-id.iat,60);
  assert.equal(access.client_id,id.aud);
  const row = f.db.prepare('SELECT * FROM sessions WHERE id=?').get(access.sid);
  assert.equal(row.token_hash,sha(data.refresh_token));
  assert.equal(row.idle_expires_at-f.now,30*86400);
  assert.equal(row.abs_expires_at-f.now,90*86400);
  assert.deepEqual(await (await f.grant(flow)).json(),{error:'invalid_grant'});
  assert.equal(await f.rpc().validateSession(data.refresh_token),null);
});

test('a missing Authorization header never admits another client or consumes its code',async t=>{
  const f = await phoneFixture(t);
  const redeem = t.mock.method(OidcStore.prototype,'redeem');
  for (const id of ['forum-synthetos','run','accounts']) {
    const flow = await f.authorize(id==='accounts'?'run':id);
    if (id==='accounts') f.db.prepare("UPDATE auth_codes SET client='accounts' WHERE code_hash=?").run(sha(flow.code));
    const res = await f.grant(flow,{client_id:id});
    assert.equal(res.status,401);
    assert.equal(redeem.mock.callCount(),0);
    assert.deepEqual(await res.json(),{error:'invalid_client'});
    assert.equal(f.db.prepare('SELECT used_at FROM auth_codes WHERE code_hash=?').get(sha(flow.code)).used_at,null);
  }
});

test('public grant checks origin, authentication path, form, capability, PKCE, and the originating session',async t=>{
  const f = await phoneFixture(t);
  const flow = await f.phone('ios');
  for (const header of [{Authorization:''},{Authorization:'Basic '+btoa('run-pendant-ios:invalid')}]) {
    assert.equal((await f.grant(flow,{},header)).status,401);
  }
  assert.equal((await f.grant(flow,{},{Origin:'https://example.test'})).status,400);
  assert.equal((await f.grant(flow,{other:'unexpected'})).status,400);
  assert.deepEqual(await (await f.grant(flow,{code_verifier:(await f.params()).pkce.verifier})).json(),{error:'invalid_grant'});
  f.db.exec("UPDATE roles SET role='member'");
  assert.deepEqual(await (await f.grant(flow)).json(),{error:'invalid_grant'});
  f.db.exec("UPDATE roles SET role='tester'; UPDATE sessions SET revoked_at=created_at,revoke_reason='test'");
  assert.deepEqual(await (await f.grant(flow)).json(),{error:'invalid_grant'});
  assert.equal(f.db.prepare('SELECT used_at FROM auth_codes').get().used_at,null);
});

test('the ninth sign-in evicts by last use across both platforms in the creation batch',async t=>{
  const f = await phoneFixture(t);
  const flows = await Promise.all(Array.from({length:9},(_,i)=>f.phone(i%2?'android':'ios')));
  const responses = await Promise.all(flows.map(flow=>f.grant(flow)));
  for (const res of responses) assert.equal(res.status,200);
  const count = () => f.db.prepare("SELECT count(*) n FROM sessions WHERE client IN (SELECT client FROM public_clients) AND revoked_at IS NULL").get().n;
  assert.equal(count(),8);
  const live = f.db.prepare("SELECT id FROM sessions WHERE client<>'accounts' AND revoked_at IS NULL ORDER BY id").all();
  f.now+=20;
  f.db.prepare("UPDATE sessions SET last_seen_at=? WHERE client<>'accounts' AND revoked_at IS NULL").run(f.now-1);
  f.db.prepare('UPDATE sessions SET created_at=created_at-1,auth_at=auth_at-1 WHERE id=?').run(live[0].id);
  f.db.prepare('UPDATE sessions SET last_seen_at=created_at WHERE id=?').run(live[1].id);
  assert.equal((await f.grant(await f.phone())).status,200);
  assert.equal(count(),8);
  assert.equal(f.db.prepare('SELECT revoke_reason FROM sessions WHERE id=?').get(live[1].id).revoke_reason,'evicted');
  assert.equal(f.db.prepare("SELECT revoked_at FROM sessions WHERE client='accounts'").get().revoked_at,null);
});
