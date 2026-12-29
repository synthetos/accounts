import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { test } from 'node:test';
import { peoplePage } from '../src/people-page.ts';

const person = { id: 'usr_example', revision: '1', githubId: '123', login: 'alice', name: 'Alice', role: 'tester' };
const event = { actor: 'admin', login: 'alice', githubId: '123', oldRole: 'member', newRole: 'tester', reason: 'Bench access', at: 1_700_000_000 };
const filter = { role: 'tester', page: 2 };

// Pin the filtered history hint and original unfiltered HTML, including whitespace and attribute order.
test('People HTML matches the populated admin and empty moderator baselines', () => {
  const digest = html => createHash('sha256').update(html).digest('hex');
  assert.equal(digest(peoplePage([person], [event], 'ali', { csrf: 'csrf', filter })),
    '15750f9adf0ce27f9cfb82b74fa9e89972a2642f96f2d44f2cb5d47060c96bc4');
  assert.equal(digest(peoplePage([], [], '', { csrf: null })),
    '94f46e2157b44231d40c5400a375a5a066b1a35831f84097939ef2da1c9da9ca');
});

test('People escapes display labels in text and role controls', () => {
  const login = '"><svg onload=alert(1)>';
  const html = peoplePage([{ ...person, login, name: "O'Neil & <b>" }],
    [{ ...event, actor: login, reason: '</td><script>' }], '', { csrf: 'csrf', saved: { login, role: 'tester' } });
  assert.ok(html.includes('Saved. @&quot;&gt;&lt;svg onload=alert(1)&gt; was assigned the tester role.'));
  assert.ok(html.includes('aria-label="Role for @&quot;&gt;&lt;svg onload=alert(1)&gt;"'));
  assert.ok(html.includes('<span class="secondary">O&#39;Neil &amp; &lt;b&gt;</span>'));
  assert.ok(html.includes('<td data-label="Changed by">@&quot;&gt;&lt;svg onload=alert(1)&gt;</td>'));
  assert.ok(html.includes('<td data-label="Reason">&lt;/td&gt;&lt;script&gt;</td>'));
  assert.doesNotMatch(html, /<svg|<script|<b>/);
});

test('People escapes the search field and encodes the query in actions and links', () => {
  const html = peoplePage([person], [], '"><x>&role=admin', { csrf: 'csrf', filter });
  assert.ok(html.includes('value="&quot;&gt;&lt;x&gt;&amp;role=admin"'));
  const query = '?q=%22%3E%3Cx%3E%26role%3Dadmin&amp;role=tester&amp;page=';
  assert.ok(html.includes(`action="/admin/people/change${query}2"`));
  assert.ok(html.includes(`href="/admin/people${query}1#search"`));
});
