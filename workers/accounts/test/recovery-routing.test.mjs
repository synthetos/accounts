import assert from 'node:assert/strict';
import { test } from 'node:test';
import { signInProblem } from '../src/page.ts';
import { browserFallback, formProblem } from '../src/recovery.ts';
import { savedChange, peopleReturnQuery } from '../src/people-query.ts';
import { origin } from './fixture.mjs';

const denied = 'Access denied.';
const invited = 'This GitHub account has not been invited. Accounts are invite-only for now.';
const admin = '/admin/people';
const callback = '/auth/github/callback';

test('Sign-in notices require the matching route, status and error', () => {
  for (const [path, status, reason] of [
    ['/account', 403, denied], [admin, 403, 'request_refused'], [admin, 400, denied],
    ['/account', 403, invited], [callback, 400, invited], [callback, 403, denied],
    ['/authorize/resume/abc', 403, 'request_refused'],
  ]) assert.equal(signInProblem(path, status, reason), null);
});

test('Form recovery never reuses another action’s error or the wrong status', () => {
  for (const [path, status, reason] of [
    [admin + '/change', 400, 'This changed since you loaded the page. Refresh and try again.'],
    [admin + '/add', 400, denied], [admin + '/change', 400, 'csrf_denied'],
    ['/account/delete', 400, 'csrf_denied'], ['/account/identities/link', 403, 'other'],
    ['/account/delete', 403, 'step_up_required'], ['/elsewhere', 403, 'csrf_denied'],
  ]) {
    const req = new Request(origin + path, { method: 'POST', headers: { Accept: 'text/html' } });
    assert.equal(formProblem(req, path, status, reason), null);
  }
});

test('People can display the account service outage page', async () => {
  const request = new Request(origin + admin, { headers: { Accept: 'text/html' } });
  const response = browserFallback(request, 503, 'service_unavailable');
  assert.equal(response.status, 503);
  assert.match(await response.text(), /Accounts is unavailable/);
});

test('Only a complete role receipt and valid change filters can be replayed', () => {
  assert.equal(savedChange(new URL(origin + admin + '?saved=xrol_' + 'a'.repeat(43))), null);
  assert.equal(peopleReturnQuery(new Request(origin + admin + '/add?q=alice')), '');
  assert.equal(peopleReturnQuery(new Request(origin + admin + '/change?page=0')), '');
});
