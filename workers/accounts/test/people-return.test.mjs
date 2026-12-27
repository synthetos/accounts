import { test } from 'node:test';
import assert from 'node:assert/strict';
import { adminFixture } from './roles-fixture.mjs';
import { directory } from './people-load.mjs';

const html = { Accept: 'text/html' };

test('Back to People preserves the directory when a row changed or its form expired', async t => {
  const f = await directory();
  t.after(f.close);
  const query = '?q=person-4&role=member&page=2';
  const fields = { github_id: '900499', role: 'tester', reason: 'private-value', revision: 'stale', csrf: await f.csrf() };
  for (const status of [409, 403]) {
    const result = await f.post('change' + query + '&saved=discarded', fields, html);
    assert.equal(result.status, status);
    const body = await result.text();
    assert.match(body, /href="\/admin\/people\?q=person-4&amp;role=member&amp;page=2#search">Back to People<\/a>/);
    assert.doesNotMatch(body, /private-value|discarded/);
    f.now += 601;
  }
});

test('last-admin refusal retains the filter and invalid queries never enter recovery links', async t => {
  const f = await adminFixture();
  t.after(f.close);
  const fields = { github_id: '12345', role: 'member', reason: 'handover', revision: await f.revision('12345') };
  const denied = await f.post('change?q=fixture&role=admin&page=1', fields, html);
  assert.equal(denied.status, 409);
  assert.match(await denied.text(), /href="\/admin\/people\?q=fixture&amp;role=admin&amp;page=1#search">Back to People/);
  for (const query of ['?q=abc%26role%3Dadmin', '?role=member&role=admin', '?page=-1']) {
    const expired = await f.post('change' + query, { ...fields, csrf: 'bad' }, html);
    assert.equal(expired.status, 403);
    assert.match(await expired.text(), /href="\/admin\/people">Back to People/);
  }
});

for (const role of ['member', 'tester']) {
  test(`self-demotion to ${role} confirms on the account page with a recent matching receipt`, async t => {
    const f = await adminFixture();
    t.after(f.close);
    const other = await f.add('admin');
    const saved = await f.change('12345', role);
    assert.equal(saved.status, 303);
    const url = saved.headers.get('Location');
    assert.match(url, /^\/account\?saved=rol_[\w-]{43}$/);
    const page = async path => {
      const response = await f.admin(path);
      assert.equal(response.status, 200);
      return response.text();
    };
    const line = `Your role is now ${role}.`;
    assert.ok((await page(url)).includes(line));
    assert.equal((await f.admin('/admin/people')).status, 403);
    assert.doesNotMatch(await page('/account'), /Your role is now/);
    assert.doesNotMatch(await page(url + '&saved=other'), /Your role is now/);
    assert.doesNotMatch(await page(other.headers.get('Location').replace('/admin/people', '/account')), /Your role is now/);
    f.now += 61;
    assert.doesNotMatch(await page(url), /Your role is now/);
  });
}

test('a moderator can return to People, and another person’s demotion keeps the administrator there', async t => {
  const f = await adminFixture();
  t.after(f.close);
  await f.add('admin');
  for (const [id, role] of [['45678', 'member'], ['45678', 'admin'], ['12345', 'moderator']]) {
    const result = await f.change(id, role);
    const location = result.headers.get('Location');
    assert.match(location, /^\/admin\/people\?saved=/);
    assert.equal((await f.admin(location)).status, 200);
  }
});

test('a receipt must be for this actor, their own account and their current role', async t => {
  const f = await adminFixture();
  t.after(f.close);
  await f.add('admin');
  await f.change('12345', 'member');
  const user = id => f.db.prepare('SELECT user_id FROM identities WHERE provider_subject=?').get(id).user_id;
  const me = user('12345'), other = user('45678');
  const insert = f.db.prepare(`INSERT INTO role_audit(id,actor_id,user_id,github_id,old_role,new_role,reason,at)
    VALUES(?,?,?,?,'admin',?,'Review',?)`);
  for (const [key, actor, target, role] of [
    ['a', other, other, 'member'],
    ['b', me, other, 'member'],
    ['c', me, me, 'tester'],
  ]) {
    const id = 'rol_' + key.repeat(43);
    insert.run(id, actor, target, target === me ? '12345' : '45678', role, f.now);
    const response = await f.admin('/account?saved=' + id);
    assert.equal(response.status, 200);
    assert.doesNotMatch(await response.text(), /Your role is now/);
  }
});
