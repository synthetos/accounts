import assert from 'node:assert/strict';
import { test } from 'node:test';
import { setup } from './oidc-fixture.mjs';
import { oidc } from '../src/oidc.ts';
import { signAccessToken } from '../src/pendant-access.ts';

async function rotation(t) {
  const f = await setup();
  t.after(f.close);
  const origin = 'https://staging.accounts.synthetos.com';
  f.env.ACCOUNT_ORIGIN = origin;
  const read = async () => (await (await oidc(new Request(origin+'/jwks'),f.env,f.now,{})).json()).keys;
  const pair = await crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},false,['sign','verify']);
  const next = await crypto.subtle.exportKey('jwk',pair.publicKey);
  const sign = () => signAccessToken(f.env,{platform:'android',client:'run-pendant-android',sub:'usr_01ARZ3NDEKTSV4RRFFQ69G5FAV',sid:'test'},f.now);
  return {f,next,read,sign};
}

test('JWKS and the Run binding publish the same public keys and only current signs',async t=>{
  const {f,next,read,sign} = await rotation(t);
  const [current] = await read();
  f.env.ID_TOKEN_NEXT_JWKS = JSON.stringify([next]);
  const keys = await read();
  assert.equal(keys.length,2);
  assert.deepEqual(await f.rpc().signingKeys(),keys);
  assert.deepEqual(keys[0],current);
  assert.equal(keys[1].x,next.x);
  assert.equal(keys[1].y,next.y);
  for (const key of keys) assert.deepEqual(Object.keys(key).sort(),['alg','crv','kid','kty','use','x','y']);
  const [header,payload,signature] = (await sign()).split('.');
  assert.equal(JSON.parse(Buffer.from(header,'base64url')).kid,current.kid);
  for (const jwk of keys) {
    const key = await crypto.subtle.importKey('jwk',jwk,{name:'ECDSA',namedCurve:'P-256'},false,['verify']);
    assert.equal(await crypto.subtle.verify({name:'ECDSA',hash:'SHA-256'},key,
      Buffer.from(signature,'base64url'),Buffer.from(header+'.'+payload)),jwk === keys[0]);
  }
});

test('an empty NEXT setting leaves signing and key publication unchanged',async t=>{
  const {f,read,sign} = await rotation(t);
  const expected = await read();
  f.env.ID_TOKEN_NEXT_JWKS = '';
  assert.deepEqual(await read(),expected);
  assert.deepEqual(await f.rpc().signingKeys(),expected);
  assert.equal(JSON.parse(Buffer.from((await sign()).split('.')[0],'base64url')).kid,expected[0].kid);
});

test('the Run binding cannot read signing keys when accounts is disabled',async t=>{
  const {f,read} = await rotation(t);
  f.env.AUTH_ENABLED = 'false';
  await assert.rejects(f.rpc().signingKeys(),/service_unavailable/);
  await assert.rejects(read,/service_unavailable/);
});

test('NEXT refuses private fields, ambiguous keys, invalid ids and malformed lists',async t=>{
  const {f,next,read,sign} = await rotation(t);
  const [current] = await read();
  f.env.ID_TOKEN_NEXT_JWKS = '[]';
  assert.deepEqual(await read(),[current]);
  const extra = await crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},false,['sign','verify']);
  const second = await crypto.subtle.exportKey('jwk',extra.publicKey);
  for (const value of [[{...next,d:null}], [{...next,d:''}], [next,second], [current],
    [{...next,kid:'wrong'}], {keys:[next]}, null]) {
    f.env.ID_TOKEN_NEXT_JWKS = JSON.stringify(value);
    await assert.rejects(read);
    await assert.rejects(sign);
    await assert.rejects(f.rpc().signingKeys(),/service_unavailable/);
  }
  f.env.ID_TOKEN_NEXT_JWKS = JSON.stringify([next]);
  f.env.ID_TOKEN_PREVIOUS_JWKS = JSON.stringify([next]);
  await assert.rejects(read);
});
