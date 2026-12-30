import assert from 'node:assert/strict';
import { test } from 'node:test';
import { sha } from './fixture.mjs';
import { claims, phoneFixture } from './pendant-flow.mjs';

const android = 'run-pendant-android';
const day = 86400;
async function start(t) {
  const f = await phoneFixture(t);
  const initial = await (await f.grant(await f.phone())).json();
  const sid = claims(initial.access_token).sid;
  const read = () => f.db.prepare('SELECT * FROM sessions WHERE id=?').get(sid);
  const renew = (token=initial.refresh_token,id=android) => f.post({grant_type:'refresh_token',client_id:id,refresh_token:token});
  async function rotate(token) {
    const response = await renew(token);
    assert.equal(response.status,200);
    const data = await response.json();
    assert.deepEqual(Object.keys(data).sort(),['access_token','expires_in','refresh_token','scope','token_type']);
    assert.equal(claims(data.access_token).sid,sid);
    assert.equal(claims(data.access_token).iat,f.now);
    assert.equal(data.expires_in,300);
    assert.equal(data.scope,'openid run.pendant');
    assert.equal(data.token_type,'Bearer');
    assert.notEqual(data.refresh_token,token ?? initial.refresh_token);
    return data.refresh_token;
  }
  return {f,read,renew,rotate,first:initial.refresh_token};
}

test('two lost answers retain the first deadline and retire each unused successor',async t=>{
  const {f,read,rotate,renew,first} = await start(t);
  const at = f.now;
  const b = await rotate();
  f.now+=30;
  const c = await rotate();
  f.now+=29;
  const d = await rotate();
  const row = read();
  assert.equal(row.token_hash,sha(d));
  assert.equal(row.prev_token_hash,sha(first));
  assert.equal(row.rotated_at,at);
  assert.equal(row.last_seen_at,f.now);
  assert.equal(row.idle_expires_at,f.now+30*day);
  assert.equal(row.abs_expires_at,at+90*day);
  const retired = f.db.prepare('SELECT token_hash FROM refresh_retired').all().map(r=>r.token_hash);
  assert.deepEqual(retired.sort(),[first,b,c].map(sha).sort());
  const retirements = f.db.prepare('SELECT retired_at FROM refresh_retired ORDER BY retired_at').all();
  assert.deepEqual(retirements.map(r=>r.retired_at),[at,at+30,at+59]);
  f.now+=2;
  assert.deepEqual(await (await renew()).json(),{error:'invalid_grant'});
  assert.equal(read().revoke_reason,'refresh_reuse');
  assert.equal(read().token_hash,sha(d));
  assert.equal(f.db.prepare('SELECT count(*) n FROM refresh_retired').get().n,3);
  assert.equal(f.db.prepare("SELECT count(*) n FROM security_audit WHERE event='session.refresh_reuse'").get().n,1);
});

test('simultaneous requests rotate once and issue one grace replacement',async t=>{
  const {f,read,rotate,first} = await start(t);
  const pair = await Promise.all([rotate(),rotate()]);
  assert.notEqual(pair[0],pair[1]);
  assert.equal(pair.filter(token=>sha(token)===read().token_hash).length,1);
  assert.equal(read().prev_token_hash,sha(first));
  assert.equal(f.db.prepare('SELECT count(*) n FROM refresh_retired').get().n,2);
});

test('nine simultaneous answers leave only the newest usable and every other answer triggers reuse',async t=>{
  for (let victim=0;victim<8;victim++) {
    const {f,read,rotate,renew,first} = await start(t);
    const answers = await Promise.all(Array.from({length:9},()=>rotate()));
    const row = read();
    assert.equal(row.prev_token_hash,sha(first));
    assert.equal(new Set(answers).size,9);
    const older = answers.filter(answer=>sha(answer)!==row.token_hash);
    assert.equal(older.length,8);
    const history = f.db.prepare('SELECT token_hash FROM refresh_retired').all();
    assert.deepEqual(history.map(r=>r.token_hash).sort(),[first,...older].map(sha).sort());
    assert.deepEqual(await (await renew(older[victim])).json(),{error:'invalid_grant'});
    assert.equal(read().revoke_reason,'refresh_reuse');
  }
});

test('confirmed reuse does not even request the over-budget answer',async t=>{
  const {f,rotate,renew} = await start(t);
  const current = await rotate();
  await rotate(current);
  const prepared = t.mock.method(f.env.IDENTITY.withSession('first-primary'),'prepare');
  assert.deepEqual(await (await renew()).json(),{error:'invalid_grant'});
  const probes = prepared.mock.calls.filter(({arguments:[sql]})=>
    sql.startsWith('SELECT 1 FROM sessions') && sql.includes('refresh_retired'));
  assert.equal(probes.length,0);
});

test('use after the successor has been used revokes even inside grace',async t=>{
  const {read,renew,rotate} = await start(t);
  const b = await rotate();
  const c = await rotate(b);
  assert.equal((await renew()).status,400);
  assert.equal(read().revoke_reason,'refresh_reuse');
  assert.equal((await renew(c)).status,400);
});

test('old hashes after seven days are refused without revocation and pruning is bounded',async t=>{
  const {read,f,renew,rotate} = await start(t);
  const b = await rotate();
  f.now+=7*day+1;
  assert.equal((await renew()).status,400);
  assert.equal(read().revoked_at,null);
  const insert = f.db.prepare('INSERT INTO refresh_retired VALUES (?,?,?)');
  for (let i=0;i<110;i++) insert.run(sha('retired'+i),read().id,1);
  await rotate(b);
  assert.equal(f.db.prepare('SELECT count(*) n FROM refresh_retired WHERE retired_at=1').get().n,10);
});

test('a full window still accepts grace, counts it and revokes reuse at the original deadline',async t=>{
  const {f,read,renew,rotate,first} = await start(t);
  const at = f.now;
  for(let i=0;i<10;i++) await rotate();
  f.now+=59;
  const newest = await rotate();
  assert.equal(read().rotated_at,at);
  assert.equal(f.db.prepare('SELECT count(*) n FROM refresh_retired').get().n,11);
  assert.equal((await renew(newest)).status,429);
  f.now++;
  assert.deepEqual(await (await renew(first)).json(),{error:'invalid_grant'});
  assert.equal(read().revoke_reason,'refresh_reuse');
  assert.equal(read().token_hash,sha(newest));
});

test('all ten attempts including grace count and rate limiting never revokes',async t=>{
  const {f,read,renew,rotate} = await start(t);
  let current;
  for (let i=0;i<10;i++) current=await rotate();
  const result = await renew(current);
  assert.equal(result.status,429);
  assert.ok(result.headers.has('Retry-After'));
  assert.deepEqual(await result.json(),{error:'rate_limited'});
  assert.equal(read().revoked_at,null);
  assert.equal(read().token_hash,sha(current));
  f.now+=600;
  await rotate(current);
});

test('a spent renewal window applies only to the current token of that session',async t=>{
  const {first,rotate,renew,read}=await start(t);
  let current=first;
  for (let i=0;i<10;i++) current=await rotate();
  assert.equal((await renew(current)).status,429);
  const unknown=await renew('x'.repeat(current.length));
  assert.equal(unknown.status,400);
  assert.deepEqual(await unknown.json(),{error:'invalid_grant'});
  assert.equal(read().revoked_at,null);
  assert.equal(read().token_hash,sha(current));
});

test('renewal requires the same public client, a live session and run.connect',async t=>{
  const {f,read,renew} = await start(t);
  for (const id of ['run','accounts','forum-synthetos','unknown']) assert.equal((await renew(undefined,id)).status,401);
  assert.equal((await renew(undefined,'run-pendant-ios')).status,400);
  assert.equal(read().revoked_at,null);
  for (const sql of ["UPDATE users SET status='locked'","UPDATE roles SET role='member'",
    "UPDATE sessions SET revoked_at=created_at,revoke_reason='test'"]) {
    const previous = read();
    f.db.exec(sql);
    assert.deepEqual(await (await renew()).json(),{error:'invalid_grant'});
    f.db.exec("UPDATE users SET status='active'; UPDATE roles SET role='tester'; UPDATE sessions SET revoked_at=NULL,revoke_reason=NULL");
    assert.equal(read().token_hash,previous.token_hash);
  }
});

test('a renewal one second before absolute expiry covers the last possible relay session',async t=>{
  const {f,read,rotate,renew,first} = await start(t);
  const end=read().abs_expires_at;
  let current=first;
  for(let i=0;i<3;i++) {
    f.now+=29*day;
    current=await rotate(current);
  }
  f.now=end-1;
  const response=await renew(current);
  assert.equal(response.status,200);
  const data=await response.json();
  const {iat,exp,sid}=claims(data.access_token);
  assert.equal(iat,end-1);
  assert.equal(exp,iat+300);
  assert.equal(data.expires_in,300);
  assert.equal(read().abs_expires_at,end);
  f.now=exp+60+12*3600;
  assert.equal(await f.rpc().pendantSessionActive(sid),'active');
  f.now++;
  assert.equal(await f.rpc().pendantSessionActive(sid),'revoked');
});

test('renewal cannot extend absolute expiry or revive an idle session',async t=>{
  const {f,read,rotate,renew} = await start(t);
  const end=read().abs_expires_at;
  f.now+=30*day;
  assert.equal((await renew()).status,400);
  f.now-=day;
  let current = await rotate();
  for(let i=0;i<2;i++) { f.now+=29*day; current=await rotate(current); }
  assert.equal(read().idle_expires_at,end);
  f.now=end;
  assert.equal((await renew(current)).status,400);
});
