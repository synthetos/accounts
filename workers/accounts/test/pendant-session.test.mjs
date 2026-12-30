import assert from 'node:assert/strict';
import { test } from 'node:test';
import { phoneFixture, claims } from './pendant-flow.mjs';

async function session(t) {
  const f = await phoneFixture(t);
  const data = await (await f.grant(await f.phone())).json();
  const {sid} = claims(data.access_token);
  const status = (id=sid) => f.rpc().pendantSessionActive(id);
  return {f,sid,status};
}

test('the relay check never writes or cuts live links for expiry or eviction',async t=>{
  const {f,sid,status} = await session(t);
  const changes = () => f.db.prepare('SELECT total_changes() n').get().n;
  const before = changes();
  f.now+=601;
  assert.equal(await status(),'active');
  f.now+=90*86400;
  assert.equal(await status(),'active');
  assert.equal(changes(),before);
  f.db.prepare("UPDATE sessions SET revoked_at=?,revoke_reason='evicted' WHERE id=?").run(f.now,sid);
  assert.equal(await status(),'active');
  f.db.prepare("UPDATE roles SET role='member'").run();
  assert.equal(await status(),'revoked');
});

test('only known public sessions with an active user and run.connect can stay active',async t=>{
  const {f,status,sid} = await session(t);
  const pc = await f.exchange(await f.authorize());
  assert.equal(await status(pc.session.id),'revoked');
  assert.equal(await status(f.db.prepare("SELECT id FROM sessions WHERE client='accounts'").get().id),'revoked');
  assert.equal(await status('unknown'),'revoked');
  f.db.exec("UPDATE users SET status='locked'");
  assert.equal(await status(),'revoked');
  f.db.exec("UPDATE users SET status='active'; UPDATE roles SET role='member'");
  assert.equal(await status(),'revoked');
  f.db.exec("UPDATE roles SET role='tester'");
  for (const reason of ['refresh_reuse','user_revoked']) {
    f.db.prepare('UPDATE sessions SET revoked_at=?,revoke_reason=? WHERE id=?').run(f.now,reason,sid);
    assert.equal(await status(),'revoked');
  }
});

test('a stale registration for a confidential client cannot authorize a live link',async t=>{
  const {f,status} = await session(t);
  // Simulate an inconsistent registry in this isolated in-memory fixture.
  f.db.exec("DROP TRIGGER public_client_binding");
  f.db.prepare("UPDATE oauth_clients SET kind='confidential',secret_hash=? WHERE id='run-pendant-android'").run('0'.repeat(64));
  assert.equal(await status(),'revoked');
});

test('account session controls distinguish Android from iPhone',async t=>{
  const f = await phoneFixture(t);
  for (const [platform,label] of [['android','Android'],['ios','iPhone']]) {
    const {sid} = claims((await (await f.grant(await f.phone(platform))).json()).access_token);
    const response = await f.call('/',{headers:{Cookie:f.accountCookie}});
    assert.equal(response.status,200);
    const html = await response.text();
    const row = html.split('</tr>').find(section=>section.includes(sid));
    assert.ok(row?.includes('Sign out of Run pendant ('+label+')'));
  }
});
