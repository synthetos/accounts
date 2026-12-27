import { test } from 'node:test';
import assert from 'node:assert/strict';
import { setup, runRedirect } from './oidc-fixture.mjs';
import { adminFixture } from './roles-fixture.mjs';

test('anonymous authorization distinguishes silent, interactive and invalid resume requests', async t => {
  const f = await setup();
  t.after(() => f.close());
  const { params } = await f.params();
  params.set('prompt', 'none');
  const silent = await f.call('/authorize?' + params);
  const expected = new URL(runRedirect);
  expected.searchParams.set('error', 'login_required');
  expected.searchParams.set('state', params.get('state'));
  assert.equal(silent.status, 303);
  assert.equal(silent.headers.get('Location'), expected.href);
  assert.equal(silent.headers.get('Set-Cookie'), null);
  params.delete('prompt');
  const interactive = await f.call('/authorize?' + params);
  assert.equal(interactive.status, 303);
  assert.match(interactive.headers.get('Location'), /^\/login\?return_to=\/authorize\/resume\/[0-9a-f]{64}$/);
  assert.match(interactive.headers.get('Set-Cookie'), /^__Host-acct_authorize=/);
  for (const suffix of ['bad', 'a'.repeat(64), 'a'.repeat(64) + '?q=1']) {
    assert.equal((await f.call('/authorize/resume/' + suffix)).status, 400);
  }
});

test('People routes reject wrong methods and unknown actions before looking up a person', async t => {
  const f = await adminFixture();
  t.after(() => f.close());
  for (const path of ['/admin/people/add', '/admin/people/change', '/admin/people/unknown']) {
    assert.equal((await f.admin(path)).status, 404);
  }
  assert.equal((await f.post('unknown', { login: 'new-person' })).status, 404);
  assert.deepEqual(f.lookupCalls, []);
  assert.equal((await f.admin()).status, 200);
});
