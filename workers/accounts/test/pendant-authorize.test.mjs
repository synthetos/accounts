import assert from 'node:assert/strict';
import { test } from 'node:test';
import { readFileSync } from 'node:fs';
import { setup } from './oidc-fixture.mjs';
import { cookie, origin, sha } from './fixture.mjs';
import { OidcStore } from '../src/oidc-store.ts';

async function phone(t, platform='android') {
  const f = await setup();
  t.after(f.close);
  f.db.exec(readFileSync('test/fixtures/pendant/staging.sql','utf8'));
  const id = 'run-pendant-'+platform;
  const callback = 'https://staging.run.synthetos.com/auth/pendant/'+platform;
  const {params} = await f.params(id);
  params.set('scope','openid run.pendant');
  params.set('redirect_uri',callback);
  const send = (query=params) => f.call('/authorize?'+query,{headers:{Cookie:f.accountCookie}});
  return {f,id,callback,params,send};
}

for (const platform of ['android','ios']) {
  test(platform+' authorization binds the callback, nonce and challenge to a single code',async t=>{
    const {f,id,callback,params,send} = await phone(t,platform);
    const response = await send();
    assert.equal(response.status,303);
    const url = new URL(response.headers.get('Location'));
    assert.equal(url.origin+url.pathname,callback);
    assert.equal(url.searchParams.get('state'),params.get('state'));
    const row = f.db.prepare('SELECT * FROM auth_codes WHERE code_hash=?').get(sha(url.searchParams.get('code')));
    assert.equal(row.client,id);
    assert.equal(row.nonce,params.get('nonce'));
    assert.equal(row.code_challenge,params.get('code_challenge'));
    assert.equal(row.redirect_uri,callback);
  });
}

test('prompt=none requires a phone nonce even when the user is signed in',async t=>{
  const {f,params,send,callback} = await phone(t);
  params.set('prompt','none');
  const absent = await f.call('/authorize?'+params);
  const redirect = new URL(absent.headers.get('Location'));
  assert.equal(redirect.origin+redirect.pathname,callback);
  assert.equal(redirect.searchParams.get('error'),'login_required');
  assert.equal(redirect.searchParams.get('state'),params.get('state'));
  assert.ok(new URL((await send()).headers.get('Location')).searchParams.get('code'));
  params.delete('nonce');
  assert.equal((await send()).status,400);
  assert.equal((await f.call('/authorize?'+params)).status,400);
  assert.equal(f.db.prepare('SELECT count(*) n FROM auth_codes').get().n,1);
});

test('signed-out phone authorization resumes once after browser login',async t=>{
  const {f,params,callback,id} = await phone(t,'ios');
  const response = await f.call('/authorize?'+params);
  assert.equal(response.status,303);
  const login = new URL(response.headers.get('Location'),origin);
  assert.equal(login.pathname,'/login');
  const path = login.searchParams.get('return_to');
  assert.match(path,/^\/authorize\/resume\//);
  const done = await f.callback(await f.start(await f.form(path)));
  assert.equal(done.headers.get('Location'),path);
  const Cookie = cookie(done,'__Host-acct_sid')+'; '+cookie(response,'__Host-acct_authorize');
  const resume = () => f.call(path,{headers:{Cookie}});
  const result = await resume();
  assert.equal(result.status,303);
  const target = new URL(result.headers.get('Location'));
  assert.equal(target.origin+target.pathname,callback);
  assert.equal(target.searchParams.get('state'),params.get('state'));
  const row = f.db.prepare('SELECT * FROM auth_codes WHERE code_hash=?').get(sha(target.searchParams.get('code')));
  assert.equal(row.client,id);
  assert.equal(row.nonce,params.get('nonce'));
  assert.equal(row.code_challenge,params.get('code_challenge'));
  assert.equal((await resume()).status,400);
});

test('public scope and nonce are mandatory and ordinary clients cannot request pendant scope',async t=>{
  const {f,send,params,callback} = await phone(t);
  for (const [field,value] of [
    ['nonce',null],['nonce',''],['nonce',' '],['scope','openid'],['scope','run.pendant'],
    ['scope','run.pendant openid'],['scope','openid  run.pendant'],['scope','openid run.pendant extra'],
    ['redirect_uri',callback+'/extra'],['code_challenge_method','plain'],
  ]) {
    const query = new URLSearchParams(params);
    if (value === null) query.delete(field); else query.set(field,value);
    assert.equal((await send(query)).status,400,field);
  }
  for (const id of ['run','forum-synthetos']) {
    const flow = await f.params(id);
    flow.params.set('scope','openid run.pendant');
    assert.equal((await send(flow.params)).status,400);
  }
  assert.equal(f.db.prepare('SELECT count(*) n FROM auth_codes').get().n,0);
});

test('the callback must be present, exact and free of credentials and fragments',async t=>{
  const {f,id,callback,send,params} = await phone(t);
  const store = new OidcStore(f.env.IDENTITY);
  assert.equal(await store.publicClient(id),null);
  for (const uri of [callback+'#part',callback.replace('://','://user@'),callback.replace('://','://:pass@')]) {
    f.db.prepare('UPDATE oauth_clients SET redirect_uris_json=? WHERE id=?').run(JSON.stringify([uri]),id);
    assert.equal(await store.publicClient(id,uri),null);
    params.set('redirect_uri',uri);
    assert.equal((await send()).status,400);
  }
});

test('discovery bytes match the pre-AC3 response with public registrations present',async t=>{
  const {f} = await phone(t);
  const res = await f.call('/.well-known/openid-configuration');
  assert.equal(res.status,200);
  assert.equal(sha(await res.text()),'3b70ca7c7dcc52a64fbd289e38abd3ebb8d360f45a4b31d1da1d49f58340edea');
});
