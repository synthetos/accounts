import { test } from 'node:test';
import assert from 'node:assert/strict';
import { adminFixture } from './roles-fixture.mjs';

test('a later change to the same person supersedes the receipt even within the same second', async t => {
  const f = await adminFixture();
  t.after(f.close);
  const receipt = (await f.add('member')).headers.get('Location').split('#')[0];
  const page = async () => (await f.admin(receipt)).text();
  await f.change('12345', 'admin');
  assert.match(await page(), /Saved. @new-person is now member/);
  await f.change('45678', 'tester');
  const updated = await page();
  assert.doesNotMatch(updated, /Saved. @new-person is now member/);
  assert.match(updated, /class="badge">tester/);
});
