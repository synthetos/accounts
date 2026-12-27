import { test } from 'node:test';
import assert from 'node:assert/strict';
import { adminFixture } from './roles-fixture.mjs';
import { directory } from './people-load.mjs';

const confirmation = /Role change saved\. <a href="#audit">View role history<\/a>/;

test('only a recent change by this administrator confirms a save', async t => {
  const f = await adminFixture();
  t.after(f.close);
  const saved = await f.add();
  const url = saved.headers.get('Location');
  assert.match(url, /^\/admin\/people\?saved=rol_[\w-]{43}#search$/);
  const html = async path => (await f.admin(path)).text();
  assert.match(await html(url), confirmation);
  assert.doesNotMatch(await html('/admin/people'), confirmation);
  assert.doesNotMatch(await html('/admin/people?saved=rol_' + 'a'.repeat(43)), confirmation);
  assert.doesNotMatch(await html(url.replace('#search', '&saved=other')), confirmation);
  const other = 'rol_' + 'b'.repeat(43);
  f.db.prepare(`INSERT INTO role_audit(id,actor_id,user_id,github_id,old_role,new_role,reason,at)
    SELECT ?,user_id,user_id,github_id,old_role,new_role,reason,at FROM role_audit WHERE github_id='45678'`).run(other);
  assert.doesNotMatch(await html('/admin/people?saved=' + other), confirmation);
  f.now += 61;
  assert.doesNotMatch(await html(url), confirmation);
});

test('the confirmation survives the last matching person leaving the page', async t => {
  const f = await directory();
  t.after(f.close);
  const query = '?q=person-4&role=member&page=2';
  const html = await (await f.admin('/admin/people' + query)).text();
  const ids = [...html.matchAll(/name="github_id" value="([^"]+)"/g)].map(m => m[1]);
  assert.ok(ids.length);
  let res;
  for (const id of ids) {
    res = await f.post('change' + query, { github_id: id, role: 'tester', reason: 'Bench', revision: await f.revision(id) });
    assert.equal(res.status, 303);
  }
  const back = await f.admin(res.headers.get('Location'));
  assert.equal(back.status, 303);
  assert.match(await (await f.admin(back.headers.get('Location'))).text(), confirmation);
});
