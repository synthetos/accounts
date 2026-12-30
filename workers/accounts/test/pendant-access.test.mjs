import assert from 'node:assert/strict';
import { test } from 'node:test';
import { signAccessToken } from '../src/pendant-access.ts';
import { setup } from './oidc-fixture.mjs';
import { oidc } from '../src/oidc.ts';

const session = { sub:'usr_01ARZ3NDEKTSV4RRFFQ69G5FAV', sid:'fixture-session', platform:'ios', client:'run-pendant-ios' };
const decode = part => JSON.parse(Buffer.from(part, 'base64url').toString());

for (const prefix of ['', 'staging.']) {
  test('access claims and signature are bound to '+(prefix || 'production'),async t=>{
    const f = await setup();
    t.after(f.close);
    const iss = 'https://'+prefix+'accounts.synthetos.com';
    f.env.ACCOUNT_ORIGIN = iss;
    const response = await oidc(new Request(iss+'/jwks'), f.env, f.now, {});
    const {keys:[jwk]} = await response.json();
    const key = await crypto.subtle.importKey('jwk',jwk,{name:'ECDSA',namedCurve:'P-256'},false,['verify']);
    const seen = new Set();
    for (const platform of ['ios','android','ios']) {
      const input = {...session,platform,client:'run-pendant-'+platform,client_id:'untrusted',aud:'untrusted',name:'unused',email:'unused'};
      const token = await signAccessToken(f.env,input,f.now);
      const parts = token.split('.');
      assert.equal(parts.length,3);
      const [header,payload,signature] = parts;
      assert.equal(await crypto.subtle.verify({name:'ECDSA',hash:'SHA-256'},key,
        Buffer.from(signature,'base64url'),Buffer.from(header+'.'+payload)),true);
      assert.deepEqual(decode(header),{alg:'ES256',typ:'at+jwt',kid:jwk.kid});
      const claims = decode(payload);
      assert.deepEqual(claims,{
        iss,aud:'https://'+prefix+'run.synthetos.com/api/pendant',sub:session.sub,
        client_id:'run-pendant-'+platform,scope:'run.pendant',sid:session.sid,
        jti:claims.jti,iat:f.now,exp:f.now+300,
      });
      assert.match(claims.jti,/^[A-Za-z0-9_-]{22}$/);
      assert.equal(Buffer.from(claims.jti,'base64url').length,16);
      assert.equal(seen.has(claims.jti),false);
      seen.add(claims.jti);
    }
  });
}

test('access signing refuses unknown issuers, malformed session fields and invalid seconds',async t=>{
  const f = await setup();
  t.after(f.close);
  await assert.rejects(signAccessToken(f.env,session,f.now));
  f.env.ACCOUNT_ORIGIN = 'https://accounts.synthetos.com';
  for (const patch of [{sub:'bad'},{sid:''},{platform:'web'},{client:'run-pendant-android'},{client:'third'},{client:undefined}]) {
    await assert.rejects(signAccessToken(f.env,{...session,...patch},f.now));
  }
  for (const now of [1.5,-1,Number.MAX_SAFE_INTEGER]) await assert.rejects(signAccessToken(f.env,session,now));
});
