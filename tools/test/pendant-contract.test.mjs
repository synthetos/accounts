import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';

test('the RP guide distinguishes phone grants and the two Run binding exceptions', () => {
  const guide = readFileSync(new URL('../../docs/RP_CONTRACT.md', import.meta.url), 'utf8');
  const sections = guide.split(/^## /m);
  const phone = sections.find(section => section.startsWith('Native public clients (Run pendant)'));
  assert.ok(phone);
  const binding = sections.find(section => section.startsWith('Run binding'));
  for (const method of ['signingKeys()', 'pendantSessionActive(sid)']) {
    assert.ok(binding.includes(method) && phone.includes(method), method);
  }
  for (const value of ['run-pendant-android', 'run-pendant-ios', 'scope=openid run.pendant',
    'grant_type=refresh_token', 'POST /revoke', 'typ=at+jwt', 'expires_in=300']) {
    assert.ok(phone.includes(value), value);
  }
  assert.match(phone, /discovery document[^.]+omits[^.]+`refresh_token`, `run.pendant` and `none`/i);
});
