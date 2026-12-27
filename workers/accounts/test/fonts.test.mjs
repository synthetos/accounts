import { test } from 'node:test';
import assert from 'node:assert/strict';
import { fixture } from './fixture.mjs';

test('HTML preloads only local regular Plex and CSS uses local swap faces', async () => {
  const f = fixture();
  try {
    const login = await f.call('/login');
    assert.equal(login.headers.get('Link'), '</assets/plex-1.3.6-400.woff2>; rel=preload; as=font; type="font/woff2"; crossorigin');
    const html = await login.text();
    assert.deepEqual([...html.matchAll(/<link [^>]*href="([^"]+)"/g)].map(m => m[1]), ['/assets/accounts.css']);
    const css = await (await f.call('/assets/accounts.css')).text();
    assert.deepEqual([...css.matchAll(/url\(([^)]+)\)/g)].map(m => m[1]),
      [400, 600, 700].map(weight => '/assets/plex-1.3.6-' + weight + '.woff2'));
    assert.equal(css.match(/font-display:swap/g)?.length, 3);
    assert.equal((await f.call('/assets/accounts.css')).headers.get('Link'), null);
  } finally { f.close(); }
});
