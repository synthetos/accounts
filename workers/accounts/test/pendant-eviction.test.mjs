import assert from 'node:assert/strict';
import { test } from 'node:test';
import { AccountStore } from '../src/account-store.ts';
import { Store } from '../src/store.ts';
import { sha } from './fixture.mjs';
import { phoneFixture } from './pendant-flow.mjs';

async function evicted(t) {
  const f = await phoneFixture(t);
  for (let i=0;i<9;i++) {
    assert.equal((await f.grant(await f.phone())).status,200);
    f.now++;
  }
  const row = f.db.prepare("SELECT * FROM sessions WHERE revoke_reason='evicted'").get();
  const status = () => f.rpc().pendantSessionActive(row.id);
  assert.equal(await status(),'active');
  return {f,row,status,account:new AccountStore(f.env.IDENTITY),hash:sha(f.accountToken)};
}

for (const reason of ['user_revoked','provider_revoked','identity_unlinked']) {
  test(reason+' reaches a phone evicted from the eight renewable sessions',async t=>{
    const {f,row,status,account,hash} = await evicted(t);
    if (reason === 'user_revoked') await account.revoke(hash,null,f.now);
    if (reason === 'provider_revoked') {
      await new Store(f.env.IDENTITY).revokeFromWebhook(sha('delivery'),sha('body'),'12345',f.now);
    }
    if (reason === 'identity_unlinked') {
      f.db.prepare("UPDATE sessions SET step_up_at=? WHERE client='accounts'").run(f.now);
      f.db.prepare(`INSERT INTO identities(id,user_id,provider,provider_subject,login,linked_at)
        VALUES('other',?,'github','67890','other',?)`).run(row.user_id,f.now);
      await account.unlink(hash,row.sign_in_identity_id,f.now);
    }
    assert.equal(await status(),'revoked');
    assert.equal(f.db.prepare('SELECT revoke_reason FROM sessions WHERE id=?').get(row.id).revoke_reason,reason);
  });
}

test('expired and replaced phones remain individually manageable for the last possible relay lifetime',async t=>{
  const {f,row,account,hash}=await evicted(t);
  const page=async()=> (await f.call('/',{headers:{Cookie:f.accountCookie}})).text();
  const phones=f.db.prepare("SELECT id FROM sessions WHERE client='run-pendant-android' AND revoked_at IS NULL").all();
  const expired=phones[0].id;
  const update=f.db.prepare('UPDATE sessions SET idle_expires_at=?,abs_expires_at=? WHERE id=?');
  const end=f.now+1;
  const target=phones[2].id;
  for(const id of [expired,row.id,target]) update.run(end,end,id);
  // Keep the browser fixture signed in across the phone deadline.
  f.db.prepare("UPDATE sessions SET idle_expires_at=?,abs_expires_at=? WHERE client='accounts'").run(end+86400,end+86400);
  f.now=end+1;
  const rows=(await page()).split('</tr>');
  const session=id=>rows.find(section=>section.includes(id));
  assert.match(session(expired),/>Expired</);
  assert.match(session(row.id),/>Replaced</);
  assert.match(session(expired),/aria-label="Sign out of [^"]*Expired/);
  assert.match(session(row.id),/aria-label="Sign out of [^"]*Replaced/);
  assert.doesNotMatch(session(phones[1].id),/>(Expired|Replaced)</);
  assert.ok(session(target));
  assert.equal(await f.rpc().pendantSessionActive(target),'active');
  await account.revoke(hash,target,f.now);
  assert.equal(await f.rpc().pendantSessionActive(target),'revoked');
  // A last-minute token allows a join for five minutes plus one minute of leeway.
  const lastLinkEnd = 12 * 3600 + 300 + 60;
  for (const offset of [1,43200,43201,lastLinkEnd-1,lastLinkEnd,lastLinkEnd+1]) {
    f.now=end+offset;
    const html=await page();
    assert.ok(html.includes(phones[1].id));
    assert.ok(!html.includes(target));
    for(const id of [expired,row.id]) {
      assert.equal(html.includes(id),offset<lastLinkEnd);
      assert.equal(await f.rpc().pendantSessionActive(id),offset<lastLinkEnd?'active':'revoked');
    }
  }
});

test('an expired phone can still be signed out while its link is eligible',async t=>{
  const f = await phoneFixture(t);
  await f.grant(await f.phone());
  f.now++;
  const {id} = f.db.prepare("UPDATE sessions SET idle_expires_at=? WHERE client='run-pendant-android' RETURNING id").get(f.now);
  const account = new AccountStore(f.env.IDENTITY);
  const hash = sha(f.accountToken);
  assert.ok((await account.dashboard(hash,f.now)).sessions.some(row=>row.id===id));
  await account.revoke(hash,id,f.now);
  assert.equal(await f.rpc().pendantSessionActive(id),'revoked');
});

test('a user can find and individually sign out an evicted phone without affecting other phones',async t=>{
  const {f,row,status,account,hash} = await evicted(t);
  const listed = async () => (await account.dashboard(hash,f.now)).sessions.map(entry=>entry.id);
  assert.ok((await listed()).includes(row.id));
  await account.revoke(hash,row.id,f.now);
  assert.equal(await status(),'revoked');
  assert.ok(!(await listed()).includes(row.id));
  assert.equal((await listed()).length,9);
});
