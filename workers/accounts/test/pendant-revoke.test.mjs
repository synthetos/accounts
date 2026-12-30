import assert from 'node:assert/strict';
import { test } from 'node:test';
import { phoneFixture, claims } from './pendant-flow.mjs';
import { randomToken } from '../../../packages/auth-core/src/index.ts';
import { PhoneRenewals } from '../src/pendant-renew.ts';

const id = 'run-pendant-ios';

async function fixture(t) {
  const f = await phoneFixture(t);
  const initial = await (await f.grant(await f.phone('ios'))).json();
  const sid = claims(initial.access_token).sid;
  const row = () => f.db.prepare('SELECT * FROM sessions WHERE id=?').get(sid);
  const revoke = (patch={},headers={}) => f.post({client_id:id,token:initial.refresh_token,...patch},headers,'/revoke');
  return {f,initial,row,revoke};
}

test('revoke returns the same empty answer for other clients, unknown, current and revoked tokens',async t=>{
  const {f,row,revoke} = await fixture(t);
  for (const patch of [{client_id:'run-pendant-android'},{token:randomToken()}]) {
    const answer = await revoke(patch);
    assert.equal(answer.status,200);
    assert.equal(await answer.text(),'');
    assert.equal(row().revoked_at,null);
  }
  for (const patch of [{token_type_hint:'refresh_token'},{}]) {
    const answer = await revoke(patch);
    assert.equal(answer.status,200);
    assert.equal(await answer.text(),'');
    assert.equal(row().revoked_at,f.now);
    assert.equal(row().revoke_reason,'user_revoked');
  }
  assert.equal(f.db.prepare("SELECT COUNT(*) n FROM security_audit WHERE event='session.revoked'").get().n,1);
  assert.equal(f.db.prepare("SELECT revoked_at FROM sessions WHERE client='accounts'").get().revoked_at,null);
});

test('both matching and unknown tokens use one batch and only a miss charges the address',async t=>{
  const {f,revoke} = await fixture(t);
  const db = f.env.IDENTITY.withSession('first-primary');
  const batches = t.mock.method(db,'batch');
  for(const patch of [{token:randomToken()},{}]) {
    batches.mock.resetCalls();
    assert.equal((await revoke(patch)).status,200);
    assert.equal(batches.mock.callCount(),1);
    assert.equal(f.db.prepare('SELECT attempts FROM login_rate_limits').get().attempts,1);
  }
});

test('a token retired for seven days no longer revokes its successor',async t=>{
  const {f,initial,row,revoke} = await fixture(t);
  assert.equal((await f.post({client_id:id,grant_type:'refresh_token',refresh_token:initial.refresh_token})).status,200);
  f.now+=7*86400;
  assert.equal((await revoke()).status,200);
  assert.equal(row().revoked_at,null);
});

test('revocation rechecks registration in the batch after a client is removed',async t=>{
  const {f,initial,row} = await fixture(t);
  f.db.prepare('DELETE FROM public_clients WHERE client=?').run(id);
  await new PhoneRenewals(f.env.IDENTITY).revoke(id,initial.refresh_token,f.now,'0'.repeat(64));
  assert.equal(row().revoked_at,null);
});

test('a retired token can revoke its successor',async t=>{
  const {f,initial,row,revoke} = await fixture(t);
  const body = {client_id:id,grant_type:'refresh_token',refresh_token:initial.refresh_token};
  const result = await f.post(body);
  assert.equal(result.status,200);
  const next = (await result.json()).refresh_token;
  assert.equal((await revoke()).status,200);
  assert.equal(row().revoke_reason,'user_revoked');
  assert.equal((await f.post({...body,refresh_token:next})).status,400);
});

test('revoke accepts only single-valued public form fields and no Origin or Authorization',async t=>{
  const {f,row,revoke} = await fixture(t);
  for (const client_id of ['run','accounts','forum-synthetos','unknown']) {
    assert.equal((await revoke({client_id})).status,401);
  }
  assert.equal((await revoke({},{Authorization:''})).status,401);
  assert.equal((await revoke({},{Origin:'https://example.test'})).status,400);
  for (const patch of [{token:''},{client_id:''},{extra:'field'}]) assert.equal((await revoke(patch)).status,400);
  assert.equal((await f.post({client_id:id},{},'/revoke')).status,400);
  assert.equal((await f.post([['client_id',id],['token','a'],['token','b']],{},'/revoke')).status,400);
  assert.equal(row().revoked_at,null);
});
