import assert from 'node:assert/strict';
import { test } from 'node:test';
import { fixture, cookie } from './fixture.mjs';
import { runHome } from '../src/run-home.ts';

const ENVIRONMENTS = [
  ['https://accounts.synthetos.com', 'https://run.synthetos.com/'],
  ['https://staging.accounts.synthetos.com', 'https://staging.run.synthetos.com/'],
];
const html = { Accept: 'text/html' };

// Signs in on the fixture origin, then serves every later request as the given accounts origin.
async function signedIn(t, accountOrigin) {
  const f = fixture();
  t.after(f.close);
  const response = await f.callback(await f.start());
  f.sid = cookie(response, '__Host-acct_sid');
  if (accountOrigin) {
    f.env.ACCOUNT_ORIGIN = accountOrigin;
    f.call = (path, init = {}) => f.app.fetch(new Request(accountOrigin + path, init), f.env);
  }
  return f;
}
const openRun = home => home;
// The address of every "Open Run" link on the page.
const runLinks = page => [...page.matchAll(/<a\b[^>]*\bhref="([^"]*)"[^>]*>Open Run<\/a>/g)].map(m => m[1]);

test('the Run address is fixed per accounts environment and absent anywhere else', () => {
  for (const [accounts, run] of ENVIRONMENTS) assert.equal(runHome(accounts), run);
  for (const other of [undefined, '', 'https://accounts.example.test', 'https://staging.accounts.synthetos.com/',
    'http://accounts.synthetos.com', 'https://accounts.synthetos.com.example.test', 'https://run.synthetos.com']) {
    assert.equal(runHome(other), null, String(other));
  }
});

for (const [accounts, run] of ENVIRONMENTS) {
  test('the signed-in account page links to Run for ' + accounts + ', whatever the request says', async t => {
    const f = await signedIn(t, accounts);
    for (const path of ['/', '/account']) {
      const response = await f.call(path, { headers: { Cookie: f.sid, Referer: 'https://elsewhere.example.test/',
        'X-Forwarded-Host': 'elsewhere.example.test', Origin: 'https://elsewhere.example.test' } });
      assert.equal(response.status, 200);
      assert.deepEqual(runLinks(await response.text()), [openRun(run)], path);
    }
  });

  test('restart notices offer Run beside the sign-in link for ' + accounts, async t => {
    const f = await signedIn(t, accounts);
    const pages = {
      'sign-in link unavailable': f.call('/auth/github/callback?state=' + 'a'.repeat(43) + '&code=x', { headers: html }),
      'session ended': (async () => {
        const page = await (await f.call('/account/sessions/confirm', { headers: { Cookie: f.sid } })).text();
        const csrf = page.match(/action="\/account\/sessions\/revoke-all"[\s\S]*?name="csrf" value="([^"]+)"/)[1];
        f.now = 9_999_999_999;
        return f.call('/account/sessions/revoke-all', { method: 'POST', headers: { ...html, Cookie: f.sid, Origin: accounts,
          'Sec-Fetch-Site': 'same-origin', 'Content-Type': 'application/x-www-form-urlencoded' }, body: new URLSearchParams({ csrf }) });
      })(),
      'sign-in did not start': f.call('/login', { method: 'POST', headers: { ...html, Origin: accounts, 'Sec-Fetch-Site': 'same-origin',
        Cookie: f.sid }, body: new URLSearchParams({ csrf: 'x' }) }),
    };
    for (const [name, pending] of Object.entries(pages)) {
      const text = await (await pending).text();
      assert.match(text, /Sign in again|Start again/, name);
      assert.deepEqual(runLinks(text), [openRun(run)], name);
    }
  });
}

test('without a known environment no Run link is drawn', async t => {
  const f = await signedIn(t, null);
  const page = await (await f.call('/account', { headers: { Cookie: f.sid } })).text();
  assert.deepEqual(runLinks(page), []);
  const refused = await (await f.call('/auth/github/callback?state=' + 'a'.repeat(43) + '&code=x', { headers: html })).text();
  assert.match(refused, /Start again/);
  assert.deepEqual(runLinks(refused), []);
});
