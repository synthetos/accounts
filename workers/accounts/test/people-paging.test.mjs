import { test } from 'node:test';
import assert from 'node:assert/strict';
import { directory } from './people-load.mjs';

const ids = html => [...html.matchAll(/name="github_id" value="([^"]+)"/g)].map(match => match[1]);
const link = (html, label) => html.match(new RegExp('href="([^"]+)">' + label + '</a>'))?.[1].replaceAll('&amp;', '&');

test('500 people are reachable once each in 20 bounded pages', async t => {
  const f = await directory();
  t.after(f.close);
  const seen = new Set();
  let url = '/admin/people';
  for (let page = 1; page <= 20; page++) {
    assert.ok(url);
    const html = await (await f.admin(url)).text();
    assert.equal(ids(html).length, 25);
    assert.equal(!!link(html, 'Previous'), page > 1);
    for (const id of ids(html)) seen.add(id);
    url = link(html, 'Next');
  }
  assert.equal(url, undefined);
  assert.equal(seen.size, 500);
});

test('role and login filters survive paging, including no access and exact ID lookup', async t => {
  const f = await directory();
  t.after(f.close);
  const read = async query => (await f.admin('/admin/people?' + query)).text();
  const first = await read('q=@PERSON-4&role=member');
  const search = first.match(/class="search-form">([\s\S]*?)<\/form>/)[1];
  assert.match(search, /<select name="role">[\s\S]*<option value="member" selected>member<\/option>/);
  const next = link(first, 'Next');
  assert.ok(next);
  const last = await (await f.admin(next)).text();
  assert.deepEqual([...ids(first), ...ids(last)], Array.from({ length: 34 }, (_, i) => String(900400 + i * 3)));
  assert.deepEqual(ids(await (await f.admin(link(last, 'Previous'))).text()), ids(first));
  assert.deepEqual(ids(await read('q=900498&role=none')), ['900498']);
  assert.deepEqual(ids(await read('q=900498&role=tester')), []);
  for (const query of ['page=0', 'page=-1', 'page=1.5', 'page=1&page=2', 'role=unknown', 'role=admin&role=member']) {
    assert.equal((await f.admin('/admin/people?' + query)).status, 400);
  }
});

test('a later page submits the displayed revision once and the user leaves the filtered list', async t => {
  const f = await directory();
  t.after(f.close);
  const url = '/admin/people?role=member&page=2';
  const html = await (await f.admin(url)).text();
  const form = html.match(/class="role-form">([\s\S]*?)<\/form>/)[1];
  const fields = Object.fromEntries([...form.matchAll(/name="([^"]+)" value="([^"]+)"/g)].map(m => m.slice(1)));
  assert.equal(fields.github_id, '900076');
  const submit = () => f.post('change', { ...fields, role: 'tester', reason: 'Bench access' });
  assert.equal((await submit()).status, 303);
  assert.equal((await submit()).status, 409);
  assert.ok(!ids(await (await f.admin(url)).text()).includes('900076'));
  assert.equal((await f.roles.people('900076'))[0].role, 'tester');
  assert.equal((await f.roles.audit('900076')).length, 1);
});

test('Save returns to the same People search, role and page', async t => {
  const f = await directory();
  t.after(f.close);
  const url = '/admin/people?q=person-4&role=member&page=2';
  const html = await (await f.admin(url)).text();
  const [, action, form] = html.match(/action="([^"]+)" class="role-form">([\s\S]*?)<\/form>/);
  const fields = Object.fromEntries([...form.matchAll(/name="([^"]+)" value="([^"]+)"/g)].map(m => m.slice(1)));
  const submit = path => f.post(path.replace('/admin/people/', '').replaceAll('&amp;', '&'),
    { ...fields, role: 'tester', reason: 'Bench access' });
  const saved = await submit(action);
  assert.equal(saved.status, 303);
  assert.equal(saved.headers.get('Location').replace(/&saved=rol_[\w-]{43}#search$/, ''), url);
  const result = await (await f.admin(saved.headers.get('Location'))).text();
  assert.deepEqual(ids(result), ids(html).slice(1));
  assert.equal((await submit(action)).status, 409);
});

test('returning to a newly empty final page offers the preceding matching page', async t => {
  const f = await directory();
  t.after(f.close);
  const url = '/admin/people?q=person-4&role=member&page=2';
  const rows = ids(await (await f.admin(url)).text());
  for (const id of rows) assert.equal((await f.change(id, 'tester')).status, 303);
  const result = await f.admin(url);
  assert.equal(result.status, 303);
  assert.equal(result.headers.get('Location'), '/admin/people?q=person-4&role=member&page=1#search');
  assert.equal(ids(await (await f.admin(result.headers.get('Location'))).text()).length, 25);
});
