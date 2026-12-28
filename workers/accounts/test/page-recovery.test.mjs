import { test } from 'node:test';
import assert from 'node:assert/strict';
import { signInProblem } from '../src/page.ts';

test('expired links point back to the account without reflecting the continuation', () => {
  const html = signInProblem('/authorize/resume/private-state', 400, 'request_refused');
  assert.match(html, /Reopen the app and sign in again/);
  assert.match(html, /href="\/account">Your account/);
  assert.doesNotMatch(html, /private-state|request_refused/);
});

test('unrelated failures do not offer the wrong recovery action', () => {
  assert.equal(signInProblem('/admin/people', 503, 'Access denied.'), null);
  assert.equal(signInProblem('/admin/people/change', 400, 'request_refused'), null);
  assert.equal(signInProblem('/auth/github/callback', 400, 'verification_refused'), null);
  assert.equal(signInProblem('/login', 403, 'verification_refused'), null);
  assert.equal(signInProblem('/authorize/resume/expired', 400, 'other'), null);
});
