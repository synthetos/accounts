import assert from 'node:assert/strict';
import { test } from 'node:test';
import { people } from '../src/people.ts';
import { admission } from '../src/admission.ts';
import { Store } from '../src/store.ts';
import { RoleStore } from '../src/role-store.ts';
import { HttpError } from '../src/security.ts';
import { adminFixture } from './roles-fixture.mjs';
import { origin } from './fixture.mjs';

async function admin(t) {
  const f = await adminFixture();
  t.after(f.close);
  return f;
}

test('Malformed invitation lists cannot grant a new account access', async t => {
  const f = await admin(t);
  const db = f.env.IDENTITY.withSession('first-primary');
  for (const value of ['[', '[42]', '[null]']) {
    await assert.rejects(admission(db, value, true, 'github', '42', f.now), new HttpError(503, 'service_unavailable'));
  }
});

test('People ignores unrelated routes and moderators cannot make changes', async t => {
  assert.equal(await people(new Request(origin + '/admin/peoples'), {}, {}), null);
  const f = await admin(t);
  t.mock.method(Store.prototype, 'validate', async () => ({ role: 'moderator' }));
  const req = new Request(origin + '/admin/people/add', { method: 'POST', headers: { Cookie: f.sid } });
  await assert.rejects(people(req, f.env, { now: f.now }), new HttpError(403, 'Access denied.'));
});

test('An empty page goes back one page when possible', async t => {
  const f = await admin(t);
  const pages = [];
  t.mock.method(RoleStore.prototype, 'people', async (_, { page }) => {
    pages.push(page);
    return page === 2 ? [{}] : [];
  });
  const visit = async page => (await f.admin('/admin/people?page=' + page)).headers.get('Location');
  assert.equal(await visit(3), '/admin/people?q=&role=&page=2#search');
  assert.deepEqual(pages, [3, 2]);
  pages.length = 0;
  assert.equal(await visit(4), '/admin/people#search');
  assert.deepEqual(pages, [4, 3]);
});

test('An empty second page returns directly to the first', async t => {
  const f = await admin(t);
  const read = t.mock.method(RoleStore.prototype, 'people', async () => []);
  const response = await f.admin('/admin/people?page=2');
  assert.equal(response.headers.get('Location'), '/admin/people#search');
  assert.equal(read.mock.callCount(), 1);
});

test('The no-access filter stays selected and a receipt is required to read a saved change', async t => {
  const f = await admin(t);
  const receipt = t.mock.method(RoleStore.prototype, 'confirmsChange');
  const filtered = await f.admin('/admin/people?role=none');
  assert.match(await filtered.text(), /<option value="none" selected[^>]*>No access/);
  assert.equal(receipt.mock.callCount(), 0);
  const saved = await f.add();
  const page = await f.admin(saved.headers.get('Location'));
  assert.match(await page.text(), /<p role="status">Saved\. @new-person was assigned the tester role\./);
});

test('Adding a member and promoting them never checks for self-demotion', async t => {
  const f = await admin(t);
  const check = t.mock.method(RoleStore.prototype, 'selfDemotion');
  assert.equal((await f.add('member')).status, 303);
  assert.equal((await f.change('45678', 'moderator')).status, 303);
  assert.equal(check.mock.callCount(), 0);
});

test('Duplicate fields are refused before form verification and unknown roles cannot remove access', async t => {
  const f = await admin(t);
  const req = new Request(origin + '/admin/people/change', { method: 'POST', headers: { Cookie: f.sid } });
  const form = t.mock.fn();
  const guards = { body: async () => 'role=tester&role=admin', form };
  await assert.rejects(people(req, f.env, { now: f.now, guards }), new HttpError(400, 'request_refused'));
  assert.equal(form.mock.callCount(), 0);
  await f.add();
  assert.equal((await f.change('45678', 'unknown')).status, 400);
});

test('Missing audit writes and missing targets return conflicts for additions and revisions', async () => {
  const session = { batch: async () => [], prepare: () => ({ bind: () => ({ first: async () => null }) }) };
  const roles = new RoleStore({ withSession: () => session });
  for (const source of ['old', { subject: '42', login: 'alice', displayName: 'Alice' }]) {
    const change = { target: '42', role: 'tester', reason: 'test', now: 100, source };
    await assert.rejects(roles.change('hash', change), { status: 409 });
  }
});
