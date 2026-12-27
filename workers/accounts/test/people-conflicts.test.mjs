import { test } from 'node:test';
import assert from 'node:assert/strict';
import { adminFixture } from './roles-fixture.mjs';

test('People conflicts explain why Save failed and offer a fresh GET', async t => {
  const f = await adminFixture();
  t.after(f.close);
  await f.add();
  const reason = 'private-value';
  for (const [action, fields, message] of [
    ['add', { login: 'new-person', role: 'tester' }, 'This person already has access, change it in their row.'],
    ['change', { github_id: '45678', revision: await f.revision('45678'), role: 'tester' }, 'No change made. Refresh the people page and try again.'],
    ['change', { github_id: '12345', revision: await f.revision('12345'), role: 'member' }, 'The last administrator cannot be removed or demoted.'],
  ]) {
    const submit = Accept => f.post(action, { ...fields, reason }, { Accept });
    const plain = await submit('text/plain');
    assert.equal(plain.status, 409);
    assert.equal(await plain.text(), message);
    const browser = await submit('text/html');
    assert.equal(browser.status, 409);
    assert.match(browser.headers.get('content-type'), /^text\/html/);
    const body = await browser.text();
    assert.ok(body.includes(message));
    assert.match(body, /href="\/admin\/people"/);
    assert.doesNotMatch(body, /private-value|<form/);
  }
});
