import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { setup } from './oidc-fixture.mjs';

// registration: the SQL file to apply whole, or null to register nothing.
export async function phoneFixture(t,registration='test/fixtures/pendant/staging.sql') {
  const f = await setup();
  t.after(f.close);
  const origin = 'https://staging.accounts.synthetos.com';
  f.env.ACCOUNT_ORIGIN = origin;
  f.call = (path,init={}) => f.app.fetch(new Request(origin+path,init),f.env);
  if (registration) f.db.exec(readFileSync(registration,'utf8'));
  f.db.exec("UPDATE roles SET role='tester'");
  f.phone = async (platform='android') => {
    const id = 'run-pendant-'+platform;
    const flow = await f.params(id);
    flow.params.set('scope','openid run.pendant');
    flow.params.set('redirect_uri','https://staging.run.synthetos.com/auth/pendant/'+platform);
    const res = await f.call('/authorize?'+flow.params,{headers:{Cookie:f.accountCookie}});
    assert.equal(res.status,303);
    return {...flow,code:new URL(res.headers.get('Location')).searchParams.get('code')};
  };
  f.post = (data,headers={},path='/token') => f.call(path,{
    method:'POST',headers:{'Content-Type':'application/x-www-form-urlencoded',...headers},
    body:new URLSearchParams(data).toString(),
  });
  f.grant = (flow,patch={},headers={}) => f.post({
    grant_type:'authorization_code',client_id:flow.params.get('client_id'),code:flow.code,
    code_verifier:flow.pkce.verifier,redirect_uri:flow.params.get('redirect_uri'),...patch,
  },headers);
  return f;
}

export const claims = jwt => JSON.parse(Buffer.from(jwt.split('.')[1],'base64url').toString());
