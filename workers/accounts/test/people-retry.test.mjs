import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createApp } from '../src/app.ts';
import { githubPerson } from '../src/github-person.ts';
import { adminFixture } from './roles-fixture.mjs';
import { origin } from './fixture.mjs';

async function attempt(t, login, lookupPerson) {
  const f = await adminFixture();
  t.after(f.close);
  const app = createApp({ now: () => f.now, lookupPerson });
  const reply = await app.fetch(new Request(origin + '/admin/people/add', {
    method: 'POST', headers: { Origin: origin, Cookie: f.sid, Accept: 'text/html', 'Sec-Fetch-Site': 'same-origin' },
    body: new URLSearchParams({ csrf: await f.csrf(), login, role: 'moderator', reason: 'Review "A" & B' }),
  }), f.env);
  const html = await reply.text();
  assert.match(html, /<title>Synthetos Accounts<\/title>/);
  assert.match(html, /<form method="post" action="\/admin\/people\/add"/);
  assert.match(html, /name="csrf" value="[^"]+"/);
  assert.match(html, /value="moderator" selected/);
  assert.match(html, /value="Review &quot;A&quot; &amp; B"/);
  assert.match(html, /aria-describedby="login-error"/);
  assert.match(html, /Use up to 39 letters, numbers or hyphens/);
  return { html, status: reply.status };
}

test('invalid usernames stay in the form with guidance before lookup', async t => {
  const lookup = t.mock.fn();
  const result = await attempt(t, 'bad "user"', lookup);
  assert.equal(result.status, 400);
  assert.match(result.html, /value="bad &quot;user&quot;"/);
  assert.match(result.html, /aria-invalid="true"/);
  assert.equal(lookup.mock.callCount(), 0);
});

test('a network failure restores the form without exposing upstream details', async t => {
  const result = await attempt(t, '@alex', async () => { throw new TypeError('private upstream detail'); });
  assert.equal(result.status, 502);
  assert.match(result.html, /GitHub lookup unavailable/);
  assert.doesNotMatch(result.html, /private upstream detail|aria-invalid="true"/);
});

for (const status of [404, 502]) {
  test(`Add person preserves the form after a ${status} lookup`, async t => {
    const result = await attempt(t, '@alex', login => githubPerson(login, async () => new Response(null, { status })));
    assert.equal(result.status, status);
    assert.match(result.html, /value="@alex"/);
    assert.ok(result.html.includes(status === 404 ? 'GitHub user not found.' : 'GitHub lookup unavailable. Try again later.'));
  });
}
