import { test } from 'node:test';
import assert from 'node:assert/strict';
import { cookie } from './fixture.mjs';
import { setup } from './oidc-fixture.mjs';

const cue = 'Continue to Synthetos Run';

async function begin(f, client = 'run') {
  const { params } = await f.params(client);
  const response = await f.call('/authorize?' + params);
  assert.equal(response.status, 303);
  return { login: response.headers.get('Location'), headers: { Cookie: cookie(response, '__Host-acct_authorize') } };
}

test('the verified Run destination is visible on login and retry without consuming the request', async () => {
  const f = await setup();
  try {
    const { login, headers } = await begin(f);
    for (const path of [login, login + '&retry=1']) {
      const page = await f.call(path, { headers });
      assert.equal(page.status, 200);
      assert.ok((await page.text()).includes(cue));
      assert.equal(f.db.prepare('SELECT used_at FROM authorization_requests').get().used_at, null);
    }
  } finally { f.close(); }
});

test('direct login, a missing or different browser cookie and another app stay generic', async () => {
  const f = await setup();
  try {
    const run = await begin(f);
    const forum = await begin(f, 'forum-synthetos');
    for (const [path, headers] of [['/login?client_id=run', run.headers], [run.login, {}],
      [run.login, forum.headers], [forum.login + '&client_id=run', forum.headers]]) {
      const page = await f.call(path, { headers });
      assert.equal(page.status, 200);
      assert.ok(!(await page.text()).includes(cue));
    }
  } finally { f.close(); }
});

for (const state of ['expired', 'spent', 'unreadable', 'changed registration']) {
  test('no Run cue for a continuation with ' + state + ' state', async () => {
    const f = await setup();
    try {
      const { login, headers } = await begin(f);
      if (state === 'expired') f.now += 600;
      if (state === 'spent') f.db.prepare('UPDATE authorization_requests SET used_at=?').run(f.now);
      if (state === 'unreadable') f.db.exec("UPDATE authorization_requests SET request_enc='invalid'");
      if (state === 'changed registration') f.db.exec(`UPDATE oauth_clients SET redirect_uris_json='["https://other.example.test/callback"]' WHERE id='run'`);
      const page = await f.call(login, { headers });
      assert.equal(page.status, 200);
      assert.ok(!(await page.text()).includes(cue));
    } finally { f.close(); }
  });
}
