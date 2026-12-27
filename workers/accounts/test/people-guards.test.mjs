import { test } from 'node:test';
import assert from 'node:assert/strict';
import { adminFixture } from './roles-fixture.mjs';

const history = f => f.db.prepare("SELECT new_role FROM role_audit WHERE github_id='45678' ORDER BY rowid").all().map(r => r.new_role);
const row = async f => (await (await f.admin()).text()).split('name="github_id" value="45678">')[1].split('</form>')[0];

test('a delayed Add cannot replace the role chosen in the row', async () => {
  const f = await adminFixture(); try {
    const form = { csrf: await f.csrf(), login: 'new-person', role: 'tester', reason: 'Review' };
    assert.equal((await f.post('add', form)).status, 303);
    assert.equal((await f.change('45678', 'member')).status, 303);
    const repeat = await f.post('add', form);
    assert.equal(repeat.status, 409);
    assert.match(await repeat.text(), /already has access, change it in their row/);
    assert.deepEqual(history(f), ['tester', 'member']);
    assert.equal((await f.roles.people('45678'))[0].role, 'member');
  } finally { f.close(); }
});

for (const role of ['member', 'remove']) {
  test(`a repeated ${role} form cannot undo a same-second regrant`, async () => {
    const f = await adminFixture(); try {
      await f.add();
      const revision = (await row(f)).match(/name="revision" value="([^"]+)"/)?.[1];
      assert.ok(revision);
      const form = { csrf: await f.csrf(), github_id: '45678', role, reason: 'Review', revision };
      assert.equal((await f.post('change', form)).status, 303);
      assert.equal((await f.change('45678', 'tester')).status, 303);
      const repeat = await f.post('change', form);
      assert.equal(repeat.status, 409);
      assert.equal(await repeat.text(), 'This changed since you loaded the page. Refresh and try again.');
      assert.deepEqual(history(f), ['tester', role === 'remove' ? null : role, 'tester']);
      assert.equal((await f.roles.people('45678'))[0].role, 'tester');
    } finally { f.close(); }
  });
}

test('no access requires an explicit role selection', async () => {
  const f = await adminFixture(); try {
    await f.add();
    await f.change('45678', 'remove');
    assert.match(await row(f), /<select [^>]*required[^>]*><option value="" selected disabled>Choose a role<\/option>/);
  } finally { f.close(); }
});

test('a missing revision cannot change a role', async () => {
  const f = await adminFixture(); try {
    await f.add();
    assert.equal((await f.post('change', { github_id: '45678', role: 'member', reason: 'Review' })).status, 400);
    assert.deepEqual(history(f), ['tester']);
  } finally { f.close(); }
});
