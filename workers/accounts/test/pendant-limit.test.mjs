import { test } from 'node:test';
import assert from 'node:assert/strict';
import { randomToken } from '../../../packages/auth-core/src/index.ts';
import { OidcStore } from '../src/oidc-store.ts';
import { phoneFixture } from './pendant-flow.mjs';
import { key, keyedHash } from '../src/security.ts';

test('an unknown client 401 charges only the phone address bucket', async t=>{
  const f = await phoneFixture(t);
  const ip = '192.0.2.7';
  const res = await f.post({client_id:'unknown',token:randomToken()},{'CF-Connecting-IP':ip},'/revoke');
  assert.equal(res.status,401);
  const bucket = await keyedHash('token:'+ip,await key(f.env.RATE_KEY,'HMAC'));
  assert.deepEqual(f.db.prepare('SELECT bucket_hash,attempts FROM login_rate_limits').all()
    .map(row=>[row.bucket_hash,row.attempts]),[[bucket,1]]);
});

test('the shared address budget charges refusals and blocks both paths before lookup',async t=>{
  const f = await phoneFixture(t);
  const client_id = 'run-pendant-android';
  const headers = {'CF-Connecting-IP':'192.0.2.1'};
  const flow = await f.phone();
  const data = await (await f.grant(flow,{},headers)).json();
  const pending = await f.phone();
  const unknown = {client_id,token:randomToken()};
  const before = () => f.db.prepare('SELECT attempts,bucket_hash FROM login_rate_limits').all();
  assert.deepEqual(before(),[]);
  assert.equal((await f.post(unknown,headers,'/revoke')).status,200);
  assert.equal(before()[0].attempts,1);
  assert.ok(!before()[0].bucket_hash.includes('192.0.2.1'));
  for(let i=0;i<119;i++) assert.equal((await f.post({bad:'form'},headers)).status,400);
  assert.equal(before()[0].attempts,120);
  const reads = t.mock.method(OidcStore.prototype,'publicClient');
  const valid = {client_id,token:data.refresh_token};
  for (const response of [await f.grant(pending,{},headers),await f.post(valid,headers,'/revoke')]) {
    assert.equal(response.status,429);
    assert.ok(response.headers.has('Retry-After'));
    assert.deepEqual(await response.json(),{error:'rate_limited'});
  }
  assert.equal(reads.mock.callCount(),0);
  assert.equal(before()[0].attempts,120);
  assert.equal(f.db.prepare('SELECT count(*) n FROM sessions WHERE revoked_at IS NOT NULL').get().n,0);
  assert.equal((await f.grant(pending,{}, {'CF-Connecting-IP':'192.0.2.2'})).status,200);
  f.now+=600;
  assert.equal((await f.post(valid,headers,'/revoke')).status,200);
});

test('an oversized public grant fails authentication before client lookup and counts once', async t=>{
  const f = await phoneFixture(t);
  const reads = t.mock.method(OidcStore.prototype,'publicClient');
  const headers = {'CF-Connecting-IP':'192.0.2.1'};
  const body = {client_id:'run-pendant-ios',grant_type:'refresh_token',refresh_token:'x'.repeat(8193)};
  const response = await f.post(body,headers);
  assert.equal(response.status,401);
  assert.deepEqual(await response.json(),{error:'invalid_client'});
  assert.equal(response.headers.get('WWW-Authenticate'),'Basic realm="accounts"');
  assert.equal(f.db.prepare('SELECT attempts FROM login_rate_limits').get().attempts,1);
  assert.equal((await f.post(body,headers,'/revoke')).status,413);
  assert.equal(reads.mock.callCount(),0);
});

test('the address check never writes for successful sign-in, renewal or sign-out',async t=>{
  const f = await phoneFixture(t);
  const client_id = 'run-pendant-ios';
  const data = await (await f.grant(await f.phone('ios'))).json();
  const res = await f.post({client_id,grant_type:'refresh_token',refresh_token:data.refresh_token});
  assert.equal(res.status,200);
  const token = (await res.json()).refresh_token;
  assert.equal((await f.post({client_id,token},{},'/revoke')).status,200);
  assert.equal(f.db.prepare('SELECT count(*) n FROM login_rate_limits').get().n,0);
});
