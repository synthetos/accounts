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
  assert.equal(f.db.prepare('SELECT revoke_reason FROM sessions WHERE id=?').get(access.sid).revoke_reason,'code_replay');
  assert.equal(f.db.prepare('SELECT count(*) n FROM sessions WHERE client=?').get(id.aud).n,1);
});

test('only a complete public code replay revokes the original session once, even after renewal',async t=>{
  const f = await phoneFixture(t);
  const flow = await f.phone();
  const first = await (await f.grant(flow)).json();
  const {sub,sid,client_id} = claims(first.access_token);
  const other = await (await f.grant(await f.phone())).json();
  const later = await f.phone('ios');
  const session = id => f.db.prepare('SELECT * FROM sessions WHERE id=?').get(id);
  const audit = () => f.db.prepare("SELECT * FROM security_audit WHERE event='session.code_replay'").all();
  const before = session(sid);
  for (const patch of [
    {code_verifier:later.pkce.verifier},
    {redirect_uri:later.params.get('redirect_uri')},
    {client_id:later.params.get('client_id')},
    {client_id:later.params.get('client_id'),redirect_uri:later.params.get('redirect_uri')},
  ]) {
    const response = await f.grant(flow,patch);
    if (patch.code_verifier) assert.deepEqual(await response.json(),{error:'invalid_grant'});
    else assert.ok([400,401].includes(response.status));
    assert.deepEqual(session(sid),before);
    assert.equal(audit().length,0);
  }
  const renewed = await f.post({grant_type:'refresh_token',client_id,refresh_token:first.refresh_token});
  assert.equal(renewed.status,200);
  f.now+=1;
  for (let i=0;i<2;i++) {
    const replay = await f.grant(flow);
    assert.equal(replay.status,400);
    assert.deepEqual(await replay.json(),{error:'invalid_grant'});
    assert.equal(session(sid).revoke_reason,'code_replay');
    assert.equal(session(sid).revoked_at,f.now);
    assert.equal(await f.rpc().pendantSessionActive(sid),'revoked');
    assert.equal(session(claims(other.access_token).sid).revoked_at,null);
    assert.deepEqual(audit().map(row=>[row.user_id,row.session_id,row.client,row.at]),[[sub,sid,client_id,f.now]]);
  }
});

test('a body secret without Basic authentication preserves the confidential 401 challenge',async t=>{
  const f = await phoneFixture(t);
  const flow = await f.authorize('forum-synthetos');
  const res = await f.post({grant_type:'authorization_code',code:flow.code,
    code_verifier:flow.pkce.verifier,redirect_uri:flow.params.get('redirect_uri'),client_secret:'fixture'});
  assert.equal(res.status,401);
  assert.deepEqual(await res.json(),{error:'invalid_client'});
  const phone = await f.phone();
  assert.equal((await f.grant(phone,{client_secret:'fixture'})).status,401);
  assert.equal((await f.post({grant_type:'refresh_token',code:flow.code,code_verifier:flow.pkce.verifier,
    redirect_uri:flow.params.get('redirect_uri')})).status,401);
  assert.equal(res.headers.get('WWW-Authenticate'),'Basic realm="accounts"');
  assert.equal(f.db.prepare('SELECT used_at FROM auth_codes').get().used_at,null);
});

test('a missing or empty stored nonce prevents redemption before any session write',async t=>{
  const f = await phoneFixture(t);
  const flow = await f.phone();
  for (const nonce of [null,'']) {
    f.db.prepare('UPDATE auth_codes SET nonce=?').run(nonce);
    assert.deepEqual(await (await f.grant(flow)).json(),{error:'invalid_grant'});
    assert.equal(f.db.prepare('SELECT used_at FROM auth_codes').get().used_at,null);
    assert.equal(f.db.prepare("SELECT count(*) n FROM sessions WHERE client<>'accounts'").get().n,0);
  }
});

test('a ninth phone sign-in leaves all eight phones of another user live',async t=>{
  const f = await phoneFixture(t);
  const other = 'usr_01ARZ3NDEKTSV4RRFFQ69G5FAV';
  f.db.prepare("INSERT INTO users(id,display_name,created_at) VALUES (?,'Other',1)").run(other);
  f.db.prepare("INSERT INTO roles(user_id,role,granted_at) VALUES (?,'tester',1)").run(other);
  const insert = f.db.prepare(`INSERT INTO sessions(token_hash,id,user_id,client,created_at,last_seen_at,
    idle_expires_at,abs_expires_at,auth_at) VALUES(?,?,?,'run-pendant-ios',1,2,?,?,1)`);
  for(let i=0;i<8;i++) insert.run(sha('other'+i),'other'+i,other,f.now+100,f.now+200);
  const rows = () => f.db.prepare('SELECT * FROM sessions WHERE user_id=? ORDER BY id').all(other);
  const before = rows();
  for(let i=0;i<9;i++) assert.equal((await f.grant(await f.phone())).status,200);
  assert.equal(before.length,8);
  assert.deepEqual(rows(),before);
});

test('expired and revoked phones consume no slot and keep their original disposition',async t=>{
  const f = await phoneFixture(t);
  const ids = [];
  for(let i=0;i<9;i++) {
    if (i===7) f.now+=5;
    const grant = await (await f.grant(await f.phone())).json();
    ids.push(claims(grant.access_token).sid);
    if (i===7) {
      f.now+=1;
      f.db.prepare('UPDATE sessions SET idle_expires_at=? WHERE id=?').run(f.now,ids[7]);
    }
  }
  f.db.prepare("UPDATE sessions SET revoked_at=?,revoke_reason='user_revoked' WHERE id=?").run(f.now,ids[8]);
  assert.equal((await f.grant(await f.phone())).status,200);
  assert.equal(f.db.prepare("SELECT count(*) n FROM sessions WHERE revoke_reason='evicted'").get().n,0);
  assert.equal(f.db.prepare("SELECT count(*) n FROM sessions WHERE client<>'accounts' AND revoked_at IS NULL AND idle_expires_at>?").get(f.now).n,8);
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
