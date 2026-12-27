import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { notice, signInProblem } from '../src/page.ts';
import { browserFallback, missingPage, formProblem } from '../src/recovery.ts';

const request = (path, method = 'GET') => new Request('https://accounts.example.test' + path, {
  method, headers: { Accept: 'text/html' },
});

test('browser recovery pages retain their exact pre-migration HTML and omit private input', async () => {
  const html = [
    await missingPage(request('/missing?token=private-input')).text(),
    signInProblem('/authorize/resume/private-input', 400, 'request_refused'),
    signInProblem('/admin/people', 403, 'Access denied.'),
    await formProblem(request('/login', 'POST'), '/login', 403, 'csrf_denied').text(),
    await browserFallback(request('/admin/people/add', 'POST'), 429, 'try_again_later').text(),
  ];
  for (const body of html) {
    assert.match(body, /^<!doctype html>/);
    assert.doesNotMatch(body, /private-input/);
  }
  assert.deepEqual(html.map(body => createHash('sha256').update(body).digest('hex')), [
    // missing page, expired continuation, People denial, expired login form, People cooldown
    '039c7aae5aa1657d74f61bb1d9c44c9a2c35272ccc3f4068db9b8ece9da6d578',
    '911891e1c741e17655f6b54d53b00605fb84f46f25c5f841c71adc786dd74167',
    '7c5dfe8c7e4d75ab5f614742fd99fdf8846717723655789da85a2edc4276b93a',
    '8818e4f49dd26f19e4c32e545cb0559cfbb46d81956ba32fa50cf0b0d07091f7',
    '8dbe6f4497235a9ab8fd6942d430ddcb4167fab268a05bfc6a5e1621115ad896',
  ]);
});

test('a recovery title and explanation render as text', () => {
  const html = notice('<b>Fail</b>', 'a & b <img>', 'login');
  assert.match(html, /&lt;b&gt;Fail&lt;\/b&gt;/);
  assert.match(html, /a &amp; b &lt;img&gt;/);
  assert.match(html, /href="\/login"/);
});
