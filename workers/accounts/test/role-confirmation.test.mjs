import { test } from 'node:test';
import assert from 'node:assert/strict';
import { adminFixture } from './roles-fixture.mjs';
import { directory } from './people-load.mjs';

const confirmation = /Saved\. @new-person was assigned the tester role\. <a href="#audit">View role history<\/a>/;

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
  f.now -= 1;
  assert.doesNotMatch(await html(url), confirmation);
  f.now += 61;
  assert.match(await html(url), confirmation);
  f.now += 1;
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
  const lastLogin = 'person-' + ids.at(-1).slice(-3);
  assert.ok((await (await f.admin(back.headers.get('Location'))).text()).includes(`Saved. @${lastLogin} was assigned the tester role.`));
});

test('the receipt describes its own change even after a later removal', async t => {
  const f = await adminFixture();
  t.after(f.close);
  const grant = await f.add();
  const removal = await f.change('45678', 'remove');
  assert.match(await (await f.admin(removal.headers.get('Location'))).text(), /Saved\. @new-person’s access was removed\./);
  assert.match(await (await f.admin(grant.headers.get('Location'))).text(), confirmation);
});

test('an empty directory page never forwards malformed receipts into the redirect query', async t => {
  const f = await adminFixture();
  t.after(f.close);
  for (const receipt of ['x%26role%3Dadmin', 'rol_' + 'a'.repeat(42), 'rol_' + 'a'.repeat(44), 'bad_' + 'a'.repeat(43)]) {
    const res = await f.admin('/admin/people?q=person-4&page=99&saved=' + receipt);
    assert.equal(res.status, 303);
    assert.equal(res.headers.get('Location'), '/admin/people?q=person-4&role=&page=1#search');
  }
});
