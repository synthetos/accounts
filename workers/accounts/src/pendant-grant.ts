import { AuthError, hashToken, pkceChallenge, randomToken, signIdToken } from '../../../packages/auth-core/src/index.ts';
import type { Env } from './app.ts';
import type { Guards } from './middleware/guards.ts';
import type { Identity, OidcStore } from './oidc-store.ts';
import { ACCESS_SECONDS, pendantConfig, signAccessToken } from './pendant-access.ts';
import { check, HttpError, single } from './security.ts';
import { signing } from './signing.ts';
import { PhoneRenewals } from './pendant-renew.ts';

type Context = {env:Env; store:OidcStore; now:number};
const fields = ['grant_type','client_id','code','code_verifier','redirect_uri'];
const renewal = ['grant_type','client_id','refresh_token'];

async function phoneClient(ctx:Context, body:URLSearchParams) {
  const config = pendantConfig(ctx.env);
  const id = single(body,'client_id');
  const platform = id === config.clients.android ? 'android' : 'ios';
  check(config.clients[platform] === id,401,'invalid_client');
  const uri = new URL('/auth/pendant/'+platform,config.audience).href;
  const client = await ctx.store.publicClient(id,uri);
  check(client?.platform === platform,401,'invalid_client');
  check(ctx.env.IDENTITY,503,'service_unavailable');
  return {id,platform:client.platform,sessions:new PhoneRenewals(ctx.env.IDENTITY)};
}

export async function phoneRequest(request:Request, ctx:Context, guards:Guards) {
  const {address,charge} = await guards.rate.phone();
  try {
    if (new URL(request.url).pathname === '/revoke') {
      await phoneRevoke(request,ctx,guards,address);
      return new Response(null,{status:200});
    }
    return await phoneGrant(request,ctx,guards);
  } catch (error) {
    if (error instanceof AuthError || (error instanceof HttpError && error.status<500 && error.status!==429)) {
      await charge();
    }
    throw error;
  }
}

async function phoneRevoke(request:Request, ctx:Context, guards:Guards,address:string) {
  check(!request.headers.has('Authorization'),401,'invalid_client');
  check(!request.headers.has('Origin'));
  check(request.headers.get('Content-Type')?.split(';')[0]?.trim() === 'application/x-www-form-urlencoded');
  const body = new URLSearchParams(await guards.body('protocol'));
  for (const name of body.keys()) check(['client_id','token','token_type_hint'].includes(name) && body.getAll(name).length === 1);
  const token = single(body,'token');
  const {id,sessions} = await phoneClient(ctx,body);
  await sessions.revoke(id,token,ctx.now,address);
}

async function renew(ctx:Context, body:URLSearchParams) {
  const {id,platform,sessions} = await phoneClient(ctx,body);
  const signer = await signing(ctx.env);
  const result = await sessions.renew(id,single(body,'refresh_token'),ctx.now);
  const access = await signAccessToken(ctx.env,{platform,client:result.client,sub:result.sub,sid:result.sid},ctx.now,signer);
  return Response.json({access_token:access,token_type:'Bearer',expires_in:ACCESS_SECONDS,
    refresh_token:result.refresh,scope:'openid run.pendant'},{headers:{Pragma:'no-cache'}});
}

async function grantForm(guards:Guards) {
  try {
    return new URLSearchParams(await guards.body('protocol'));
  } catch (error) {
    // Without Basic authentication the client must be identified by a bounded form.
    if (error instanceof HttpError && error.status === 413) throw new HttpError(401,'invalid_client');
    throw error;
  }
}

async function phoneGrant(request:Request, ctx:Context, guards:Guards) {
  check(!request.headers.has('Origin'));
  check(request.headers.get('Content-Type')?.split(';')[0]?.trim() === 'application/x-www-form-urlencoded');
  const body = await grantForm(guards);
  check(!body.has('client_secret') && (!body.has('grant_type') || body.has('client_id')),401,'invalid_client');
  const allowed = body.get('grant_type') === 'refresh_token' ? renewal : fields;
  for (const name of body.keys()) check(allowed.includes(name) && body.getAll(name).length === 1);
  if (allowed === renewal) return renew(ctx,body);
  const clientId = body.get('client_id');
  check(clientId,401,'invalid_client');
  const redirectUri = single(body,'redirect_uri');
  const client = await ctx.store.publicClient(clientId,redirectUri);
  check(client && client.kind === 'binding' && client.secret_hash === null,401,'invalid_client');
  const config = pendantConfig(ctx.env);
  check(config.clients[client.platform] === clientId,401,'invalid_client');
  check(single(body,'grant_type') === 'authorization_code',400,'unsupported_grant_type');
  const challenge = await pkceChallenge(single(body,'code_verifier'));
  const codeHash = await hashToken(single(body,'code'));
  const signer = await signing(ctx.env);
  const refresh = randomToken();
  const row = await ctx.store.redeem({
    codeHash,challenge,client:clientId,kind:'binding',secretHash:null,platform:client.platform,
    redirectUri,device:null,shared:false,tokenHash:await hashToken(refresh),
  },ctx.now);
  // PHONE_GRANT requires a nonempty nonce in the conditional code update.
  const id = await signIdToken({
    iss:config.issuer, sub:row.sub, aud:clientId, iat:ctx.now, exp:ctx.now+60, auth_time:row.auth_at,
    identities:JSON.parse(row.identities_json) as Identity[], nonce:row.nonce as string,
  },signer.privateKey,signer.kid);
  const access = await signAccessToken(ctx.env,{platform:client.platform,client:row.client,sub:row.sub,sid:row.id},ctx.now,signer);
  return Response.json({access_token:access,token_type:'Bearer',expires_in:ACCESS_SECONDS,
    refresh_token:refresh,id_token:id,scope:'openid run.pendant'},{headers:{Pragma:'no-cache'}});
}
