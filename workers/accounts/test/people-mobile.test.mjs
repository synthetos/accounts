import { test } from 'node:test';
import assert from 'node:assert/strict';
import { adminFixture } from './roles-fixture.mjs';

test('People has labelled phone rows and shortcuts past the forms', async t => {
  const f = await adminFixture();
  t.after(() => f.close());
  const html = await (await f.admin()).text();
  for (const label of ['GitHub ID', 'Current role', 'When', 'Change', 'Changed by', 'Reason']) {
    assert.ok(html.includes(`data-label="${label}"`), label);
  }
  for (const id of ['search', 'audit']) {
    assert.ok(html.includes(`href="#${id}"`));
    assert.ok(html.includes(`id="${id}"`));
  }
});

test('People browser errors keep the refusal status and offer a safe way back', async t => {
  const f = await adminFixture();
  t.after(() => f.close());
  for (const [call, path, status, link, plain] of [
    [f.call, '/admin/people', 403, '/account', 'Access denied.'],
    [f.admin, '/admin/people?q=private-search&q=bad', 400, '/admin/people', 'request_refused'],
  ]) {
    const browser = await call(path, { headers: { Accept: 'text/html' } });
    assert.equal(browser.status, status);
    assert.match(browser.headers.get('content-type'), /^text\/html/);
    const body = await browser.text();
    assert.ok(body.includes(`href="${link}"`));
    assert.doesNotMatch(body, /private-search|<form/);
    const api = await call(path);
    assert.equal(api.status, status);
    assert.equal(await api.text(), plain);
  }
});
