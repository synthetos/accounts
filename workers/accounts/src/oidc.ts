import { capabilities, type Role, type Capability } from './roles.ts';
import { AuthError, clearHostCookie, hashToken, hostCookie, pkceChallenge, randomToken, readHostCookie, signIdToken } from '../../../packages/auth-core/src/index.ts';
import { base64url, decodeBase64url, utf8 } from '../../../packages/auth-core/src/encoding.ts';
import type { Env } from './app.ts';
import type { Guards } from './middleware/guards.ts';
import { OidcStore, type Authorization, type Client, type Identity, type Session } from './oidc-store.ts';
import { check, HttpError, key, seal, single, unseal } from './security.ts';
import { Store } from './store.ts';
import { confidentialClient } from './client-auth.ts';

const CONTINUATION = '__Host-acct_authorize_';
export interface ExchangeContext { redirectUri: string; deviceRecordId: string; sharedComputer?: boolean }
export interface SessionView {
  role: Role; capabilities: Capability[];
  id: string; sub: string; name: string; client: string; identities: Identity[]; authAt: number;
  idleExpiresAt: number; absoluteExpiresAt: number; deviceRecordId: string | null; sharedComputer: boolean;
}
export interface ExchangeResult { sessionToken: string; idToken: string; expiresIn: number; session: SessionView }
export function view(row: Session): SessionView {
  return { role: row.role, capabilities: capabilities(row.role), id: row.id, sub: row.sub, name: row.name, client: row.client, identities: JSON.parse(row.identities_json) as Identity[],
    authAt: row.auth_at, idleExpiresAt: row.idle_expires_at, absoluteExpiresAt: row.abs_expires_at,
    deviceRecordId: row.device_record_id, sharedComputer: row.shared_computer === 1 };
}
function bounded(value: unknown, max = 1024): asserts value is string {
  check(typeof value === 'string' && value.length > 0 && value.length <= max && !/[\x00-\x20\x7f]/.test(value));
}
export async function tokenHash(value: string): Promise<string> {
  check(typeof value === 'string' && value.length === 43 && decodeBase64url(value).length === 32);
  return hashToken(value);
}
function issuer(env: Env): string {
  const value = env.ACCOUNT_ORIGIN ?? '';
  check(value.startsWith('https://') && new URL(value).origin === value, 503, 'service_unavailable'); return value;
}
export function enabledStore(env: Env): OidcStore {
  check(env.AUTH_ENABLED === 'true' && env.IDENTITY, 503, 'service_unavailable'); issuer(env);
  return new OidcStore(env.IDENTITY);
}
function redirect(client: Client, value: string, mismatch = 'request_refused'): void {
  bounded(value, 2048);
  check(URL.canParse(value));
  const url = new URL(value);
  check(url.protocol === 'https:' && !url.username && !url.password && !url.hash);
  const registered: unknown = JSON.parse(client.redirect_uris_json);
  check(Array.isArray(registered) && registered.includes(value), 400, mismatch);
  // The run binding has one callback; deployment registration must not create ambiguous return paths.
  if (client.id === 'run') check(registered.length === 1 && client.kind === 'binding');
}
async function authorizationClient(params: URLSearchParams, store: OidcStore, nonce: string | null) {
  const id = single(params, 'client_id'); bounded(id, 100);
  const redirectUri = single(params, 'redirect_uri');
  const scope = single(params, 'scope');
  const client = await store.client(id);
  if (client) {
    check(id !== 'accounts' && scope === 'openid');
    redirect(client, redirectUri);
  } else {
    check(scope === 'openid run.pendant');
    check(nonce !== null);
    bounded(redirectUri, 2048);
    check(await store.publicClient(id, redirectUri) !== null);
  }
  return { client: id, redirectUri };
}

async function authorization(params: URLSearchParams, store: OidcStore): Promise<Authorization> {
  // Unsupported request objects, response modes, scopes and prompt combinations fail closed.
  const allowed = ['response_type','client_id','redirect_uri','scope','state','code_challenge','code_challenge_method','nonce','prompt'];
  for (const name of params.keys()) check(allowed.includes(name) && params.getAll(name).length === 1);
  check(single(params, 'response_type') === 'code' && single(params, 'code_challenge_method') === 'S256');
  const challenge = single(params, 'code_challenge'); check(challenge.length === 43 && decodeBase64url(challenge).length === 32);
  const state = single(params, 'state'); bounded(state);
  const nonce = params.has('nonce') ? single(params, 'nonce') : null; if (nonce !== null) bounded(nonce);
  const prompt = params.has('prompt') ? single(params, 'prompt') : null; check(prompt === null || prompt === 'none');
  const client = await authorizationClient(params, store, nonce);
  return { ...client, challenge, state, nonce, prompt };
}
interface PublicKey extends JsonWebKey { kid: string; alg: 'ES256'; use: 'sig'; kty: 'EC'; crv: 'P-256'; x: string; y: string }
async function publicJwk(value: JsonWebKey): Promise<PublicKey> {
  check(value.kty === 'EC' && value.crv === 'P-256' && typeof value.x === 'string' && typeof value.y === 'string' &&
    decodeBase64url(value.x).length === 32 && decodeBase64url(value.y).length === 32, 503, 'service_unavailable');
  // RFC 7638: required public EC members only, in lexicographic member order.
  const canonical = JSON.stringify({ crv: 'P-256', kty: 'EC', x: value.x, y: value.y });
  const kid = base64url(new Uint8Array(await crypto.subtle.digest('SHA-256', utf8(canonical))));
  return { kty: 'EC', crv: 'P-256', x: value.x, y: value.y, kid, alg: 'ES256', use: 'sig' };
}
async function signing(env: Env): Promise<{ privateKey: CryptoKey; kid: string; keys: PublicKey[] }> {
  check(env.ID_TOKEN_PRIVATE_JWK, 503, 'service_unavailable');
  const jwk = JSON.parse(env.ID_TOKEN_PRIVATE_JWK) as JsonWebKey;
  const current = await publicJwk(jwk);
  check(typeof jwk.d === 'string' && decodeBase64url(jwk.d).length === 32, 503, 'service_unavailable');
  const privateKey = await crypto.subtle.importKey('jwk', { ...current, d: jwk.d }, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign']);
  const publicKey = await crypto.subtle.importKey('jwk', current, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify']);
  // Refuse inconsistent private/public coordinates before any one-use code is consumed.
  const proof = utf8('synthetos-signing-key-check');
  check(await crypto.subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, publicKey,
    await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, privateKey, proof), proof), 503, 'service_unavailable');
  const keys = [current];
  if (env.ID_TOKEN_PREVIOUS_JWKS) {
    const previous: unknown = JSON.parse(env.ID_TOKEN_PREVIOUS_JWKS);
    check(Array.isArray(previous) && previous.length <= 4, 503, 'service_unavailable');
    for (const entry of previous as (JsonWebKey & { kid?: string })[]) {
      check(entry && entry.d === undefined, 503, 'service_unavailable');
      const published = await publicJwk(entry);
      check((entry.kid === undefined || entry.kid === published.kid) && !keys.some((k) => k.kid === published.kid), 503, 'service_unavailable');
      await crypto.subtle.importKey('jwk', published, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify']);
      keys.push(published);
    }
  }
  return { privateKey, kid: current.kid, keys };
}
async function exchange(env: Env, client: Client, code: string, verifier: string, context: { redirectUri: string; device: string | null; shared: boolean }, now: number): Promise<ExchangeResult> {
  redirect(client, context.redirectUri, client.kind === 'confidential' ? 'invalid_grant' : 'request_refused');
  const codeHash = await tokenHash(code).catch(error => {
    if (client.kind === 'confidential' && (error instanceof HttpError || error instanceof AuthError)) {
      throw new HttpError(400, 'invalid_grant');
    }
    throw error;
  });
  const challenge = await pkceChallenge(verifier);
  const signer = await signing(env);
  const token = randomToken();
  const row = await enabledStore(env).redeem({ codeHash, challenge, client: client.id, kind: client.kind,
    secretHash: client.secret_hash, redirectUri: context.redirectUri, device: context.device, shared: context.shared, tokenHash: await hashToken(token) }, now);
  const session = view(row);
  const idToken = await signIdToken({ iss: issuer(env), sub: row.sub, aud: client.id, iat: now, exp: now + 60,
    auth_time: row.auth_at, identities: session.identities, ...(row.nonce === null ? {} : { nonce: row.nonce }) }, signer.privateKey, signer.kid);
  return { sessionToken: token, idToken, expiresIn: row.idle_expires_at - now, session };
}
export async function exchangeRun(env: Env, code: string, verifier: string, context: ExchangeContext, now: number): Promise<ExchangeResult> {
  check(context && typeof context === 'object' && Object.keys(context).every((k) => ['redirectUri','deviceRecordId','sharedComputer'].includes(k)));
  bounded(context.deviceRecordId, 256); check(context.sharedComputer === undefined || typeof context.sharedComputer === 'boolean');
  const client = await enabledStore(env).client('run'); check(client?.kind === 'binding', 503, 'service_unavailable');
  return exchange(env, client, code, verifier, { redirectUri: context.redirectUri, device: context.deviceRecordId, shared: context.sharedComputer ?? false }, now);
}
function discovery(origin: string): Response {
  return Response.json({ issuer: origin, authorization_endpoint: `${origin}/authorize`, token_endpoint: `${origin}/token`, jwks_uri: `${origin}/jwks`,
    response_types_supported: ['code'], response_modes_supported: ['query'], grant_types_supported: ['authorization_code'],
    subject_types_supported: ['public'], id_token_signing_alg_values_supported: ['ES256'], token_endpoint_auth_methods_supported: ['client_secret_basic'],
    introspection_endpoint: `${origin}/introspect`, introspection_endpoint_auth_methods_supported: ['client_secret_basic'],
    scopes_supported: ['openid'], code_challenge_methods_supported: ['S256'], claims_supported: ['iss','sub','aud','iat','exp','auth_time','nonce','identities'],
    request_parameter_supported: false, request_uri_parameter_supported: false });
}

async function introspect(request: Request, store: OidcStore, now: number, guards: Guards): Promise<Response> {
  const client = await confidentialClient(request, store);
  await guards.rate.introspect(store, client.id);
  const body = new URLSearchParams(await guards.body('protocol'));
  for (const name of body.keys()) check(['token','token_type_hint'].includes(name) && body.getAll(name).length === 1);
  const token = single(body, 'token');
  // Unknown hints are ignored. Malformed/foreign/expired tokens all disclose only active:false.
  let hash: string; let canonical = true;
  try { hash = await tokenHash(token); } catch { canonical = false; hash = await hashToken(`invalid-introspection:${token}`); }
  const row = await store.introspect(hash, client.id, now);
  if (!canonical || row === null) return Response.json({ active: false });
  return Response.json({ active: true, client_id: client.id, sub: row.sub,
    iat: row.created_at, exp: Math.min(row.idle_expires_at, row.abs_expires_at),
    auth_time: row.auth_at, sid: row.id, identities: view(row).identities });
}

async function issueToken(client: Client, env: Env, now: number, guards: Guards): Promise<Response> {
  const body = new URLSearchParams(await guards.body('protocol'));
  for (const name of body.keys()) check(['grant_type','code','code_verifier','redirect_uri'].includes(name) && body.getAll(name).length === 1);
  check(single(body, 'grant_type') === 'authorization_code', 400, 'unsupported_grant_type');
  const result = await exchange(env, client, single(body, 'code'), single(body, 'code_verifier'),
    { redirectUri: single(body, 'redirect_uri'), device: null, shared: false }, now);
  return Response.json({ access_token: result.sessionToken, token_type: 'Bearer', expires_in: result.expiresIn, id_token: result.idToken, scope: 'openid' },
    { headers: { Pragma: 'no-cache' } });
}

async function continuation(request: Request, url: URL) {
  const resume = url.pathname.slice('/authorize/resume/'.length);
  check(resume.length === 64 && !/[^a-f0-9]/.test(resume) && !url.search);
  const nonce = readHostCookie(request.headers.get('Cookie'), CONTINUATION + await hashToken(resume)); check(nonce);
  return { resume, nonce };
}

/** Called inside the application's response-header wrapper. All failures are local, never redirected to an unverified URI. */
export async function oidc(request: Request, env: Env, now: number, guards: Guards): Promise<Response | null> {
  const url = new URL(request.url); const origin = issuer(env);
  const store = enabledStore(env);
  if (request.method === 'GET' && url.pathname === '/.well-known/openid-configuration') return discovery(origin);
  if (request.method === 'GET' && url.pathname === '/jwks') return Response.json({ keys: (await signing(env)).keys });
  if (request.method === 'POST' && url.pathname === '/introspect') return introspect(request, store, now, guards);
  if (request.method === 'POST' && url.pathname === '/token') {
    return issueToken(await confidentialClient(request, store), env, now, guards);
  }
  if (request.method !== 'GET' || (url.pathname !== '/authorize' && !url.pathname.startsWith('/authorize/resume/'))) return null;
  return authorize();

  async function authorize(): Promise<Response> {
    check(env.IDENTITY && env.OAUTH_STATE_KEY && env.RATE_KEY, 503, 'service_unavailable');
    const stateKey = await key(env.OAUTH_STATE_KEY, 'AES-GCM');
    const accountToken = readHostCookie(request.headers.get('Cookie'), '__Host-acct_sid');
    const accountHash = accountToken ? await hashToken(accountToken) : null;
    const account = accountHash ? await new Store(env.IDENTITY).validate(accountHash, now) : null;
    let flow: Authorization;
    let clearContinuation: string | null = null;
    if (url.pathname === '/authorize') {
      flow = await authorization(url.searchParams, store);
      if (account === null || accountHash === null) {
        if (flow.prompt === 'none') {
          const target = new URL(flow.redirectUri); target.searchParams.set('error','login_required'); target.searchParams.set('state',flow.state);
          return new Response(null, { status: 303, headers: { Location: target.href } });
        }
        await guards.rate.authorize();
        const resume = Array.from(crypto.getRandomValues(new Uint8Array(32)), (b) => b.toString(16).padStart(2,'0')).join('');
        const nonce = randomToken(); const hash = await hashToken(resume); const nonceHash = await hashToken(nonce);
        await store.startResume(hash, nonceHash, await seal(url.searchParams.toString(), stateKey, `${origin}|${hash}|${nonceHash}`), now);
        return new Response(null, { status: 303, headers: { Location: `/login?return_to=/authorize/resume/${resume}`,
          'Set-Cookie': hostCookie(CONTINUATION + hash, nonce, { sameSite: 'Lax', maxAge: 600 }) } });
      }
    } else {
      const { resume, nonce } = await continuation(request, url);
      if (account === null || accountHash === null) return new Response(null, { status: 303, headers: { Location: `/login?return_to=${url.pathname}` } });
      const hash = await hashToken(resume); const nonceHash = await hashToken(nonce);
      const encrypted = await store.consumeResume(hash, nonceHash, now);
      flow = await authorization(new URLSearchParams(await unseal(encrypted, stateKey, `${origin}|${hash}|${nonceHash}`)), store);
      clearContinuation = CONTINUATION + hash;
    }
    check(accountHash !== null);
    const code = randomToken(); await store.issue(await hashToken(code), accountHash, flow, now);
    const target = new URL(flow.redirectUri); target.searchParams.set('code',code); target.searchParams.set('state',flow.state);
    const headers = new Headers({ Location: target.href }); if (clearContinuation) headers.set('Set-Cookie', clearHostCookie(clearContinuation,'Lax'));
    return new Response(null, { status: 303, headers });
  }
}
