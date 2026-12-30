import { oauthFlow, sessionForms } from './session.ts';
import { formGuard } from './middleware/csrf.ts';
import { bodyReader } from './middleware/body.ts';
import { rateLimits } from './middleware/rate.ts';
import { responseHeaders } from './middleware/headers.ts';
import { Hono, type Context } from 'hono';
import type { AccountResponse } from './account.ts';
import { GitHubProvider, ProviderError, type IdentityProvider } from '../../../packages/idp/src/index.ts';
import { AuthError } from '../../../packages/auth-core/src/index.ts';
import { utf8 } from '../../../packages/auth-core/src/encoding.ts';
import { Store, type IdentityDatabase } from './store.ts';
import { check, HttpError, key } from './security.ts';

import { fontFile, fontPaths, type FontFiles } from './fonts.ts';
import { response } from './http.ts';
import { iconFiles } from './icons.ts';
import { signInRoutes } from './sign-in.ts';
import { githubWebhook } from './github-webhook.ts';
import { people } from './people.ts';
import { browserFallback, formProblem, missingPage } from './recovery.ts';
import { page, accountStyles, signInProblem } from './page.ts';
import { runHome } from './run-home.ts';
import type { ProviderProfile } from '../../../packages/idp/src/index.ts';
import { account } from './account.ts';
import { oidc } from './oidc.ts';

export interface Env {
  ID_TOKEN_PRIVATE_JWK?: string;
  ID_TOKEN_PREVIOUS_JWKS?: string;
  ID_TOKEN_NEXT_JWKS?: string;
  AUTH_ENABLED?: string;
  GITHUB_ALLOWED_IDS?: string;
  OPEN_SIGNUP?: string;
  ACCOUNT_ORIGIN?: string;
  GITHUB_APP_ID?: string;
  GITHUB_CLIENT_ID?: string;
  GITHUB_CLIENT_SECRET?: string;
  OAUTH_STATE_KEY?: string;
  FORM_KEY?: string;
  RATE_KEY?: string;
  GITHUB_WEBHOOK_SECRET?: string;
  IDENTITY?: IdentityDatabase;
}

interface Dependencies {
  fonts?: FontFiles;
  provider?: IdentityProvider;
  now?: () => number;
  lookupPerson?: (login: string) => Promise<ProviderProfile>;
}

function validate(env: Env, url: URL) {
  const origin = env.ACCOUNT_ORIGIN ?? '';
  check(new URL(origin).origin === origin && origin.startsWith('https://'), 503, 'service_unavailable');
  check(url.origin === origin, 400);
  check(env.IDENTITY && env.GITHUB_CLIENT_ID && env.GITHUB_CLIENT_SECRET && env.GITHUB_APP_ID &&
    /^[1-9][0-9]*$/.test(env.GITHUB_APP_ID) && env.GITHUB_APP_ID !== '5559540' &&
    env.OAUTH_STATE_KEY && env.FORM_KEY && env.RATE_KEY && env.GITHUB_WEBHOOK_SECRET &&
    utf8(env.GITHUB_WEBHOOK_SECRET).length >= 32, 503, 'service_unavailable');
  return { origin, db: env.IDENTITY, rateKey: env.RATE_KEY, webhook: env.GITHUB_WEBHOOK_SECRET,
    clientId: env.GITHUB_CLIENT_ID, clientSecret: env.GITHUB_CLIENT_SECRET, form: env.FORM_KEY, state: env.OAUTH_STATE_KEY };
}

async function setup(env: Env, request: Request, deps: Dependencies) {
  const url = new URL(request.url);
  const { origin, db, rateKey, webhook, clientId, clientSecret, form, state } = validate(env, url);
  const clock = deps.now ?? (() => Math.floor(Date.now() / 1000));
  const now = clock();
  check(Number.isSafeInteger(now) && now >= 0 && now <= 281_474_976_710, 503, 'service_unavailable');
  const callback = `${origin}/auth/github/callback`;
  const provider = deps.provider ?? new GitHubProvider({ clientId,
    clientSecret, redirectUri: callback });
  check(provider.name === 'github', 503, 'service_unavailable');
  const store = new Store(db, env.GITHUB_ALLOWED_IDS, env.OPEN_SIGNUP === 'true');
  const formKey = await key(form, 'HMAC');
  const stateKey = await key(state, 'AES-GCM');

  const guards = {
    body: bodyReader(request),
    form: formGuard(request, { origin, formKey, now }),
    rate: rateLimits(request, db, { store, rateKey, now }),
  };
  const forms = sessionForms(now, formKey, guards);
  const oauth = oauthFlow(origin, provider, stateKey, clock);
  return { now, store, formKey, guards, webhook, forms, oauth };
}

type Bindings = { Bindings: Env; Variables: { services: Awaited<ReturnType<typeof setup>> } };
type Accounts = Context<Bindings>;

function render(request: Request, result: AccountResponse | null) {
  if (!result || (result.status === 404 && !result.html)) return missingPage(request);
  return response(result.html ? page(result.body ?? '') : result.body, result.status,
    result.headers, { html: result.html, formHtml: result.form });
}

async function protocol(c: Accounts) {
  const result = await oidc(c.req.raw, c.env, c.var.services.now, c.var.services.guards);
  if (!result) return missingPage(c.req.raw);
  return response(result.body === null ? null : await result.text(), result.status, result.headers);
}

async function login(c: Accounts) {
  const { store, forms, oauth } = c.var.services;
  return await signInRoutes(c.req.raw, store, forms, oauth) ?? missingPage(c.req.raw);
}

async function management(c: Accounts) {
  const { forms, oauth } = c.var.services;
  const result = await account(c.req.raw, c.env, forms, oauth);
  if (!result && c.req.path === '/auth/github/callback') return login(c);
  return render(c.req.raw, result);
}

/** Test dependencies are injected by callers, never selected from requests or environment flags. */
export function createApp(deps: Dependencies = {}) {
  // Use the original encoded path. Decoding aliases here would widen the public route.
  const app = new Hono<Bindings>({ getPath: request => new URL(request.url).pathname });
  app.use(responseHeaders);
  app.onError((error, c) => failure(c.req.raw, error, c.env));
  app.notFound(c => missingPage(c.req.raw));
  app.on('GET', fontPaths, (c, next) => {
    const bytes = fontFile(c.req.path, deps.fonts);
    if (!bytes) return next();
    return new Response(bytes, { headers: { 'Content-Type': 'font/woff2' } });
  });
  app.get('/assets/accounts.css', async (c, next) => {
    // Hono dispatches HEAD through GET, but only a real GET is public.
    if (c.req.raw.method !== 'GET') return next();
    return response(accountStyles, 200, { 'Content-Type': 'text/css; charset=utf-8' });
  });
  app.on('GET', Object.keys(iconFiles), (c, next) => {
    const file = iconFiles[c.req.path];
    if (!file || c.req.raw.method !== 'GET') return next();
    return new Response(file.body, { headers: { 'Content-Type': file.type } });
  });
  app.use(async (c, next) => {
    if (c.env.AUTH_ENABLED !== 'true') return browserFallback(c.req.raw, 503, 'disabled') ??
      response('Identity service is not enabled.', 503, c.req.path === '/token' ? { Pragma: 'no-cache' } : {});
    c.set('services', await setup(c.env, c.req.raw, deps));
    await next();
  });
  // Subtree handlers authenticate even unknown actions and unsupported methods.
  app.all('/admin/people/*', async c => {
    const { now, formKey, guards } = c.var.services;
    return render(c.req.raw, await people(c.req.raw, c.env, { now, formKey, guards }, deps.lookupPerson));
  });
  app.on('GET', ['/.well-known/openid-configuration', '/jwks', '/authorize', '/authorize/resume/*'], protocol);
  app.on('POST', ['/introspect', '/token', '/revoke'], protocol);
  app.all('/', management);
  app.all('/account/*', management);
  app.all('/auth/github/callback', management);
  app.on(['GET', 'POST'], '/login', login);
  app.post('/webhooks/github', c => {
    const { store, webhook, now } = c.var.services;
    return githubWebhook(c.req.raw, store, webhook, now);
  });
  return {
    async fetch(request: Request, env: Env = {}): Promise<Response> {
      try { return await app.fetch(request, env); }
      catch (error) { return failure(request, error, env); }
    },
  };
}

function protocolFailure(path: string, error: unknown) {
  const status = error instanceof HttpError ? error.status : error instanceof AuthError ? 400 : 503;
  let code = 'invalid_request';
  if (status === 401) code = 'invalid_client';
  else if (status === 429) code = 'rate_limited';
  else if (status >= 500) code = 'server_error';
  else if (path === '/token' && error instanceof HttpError &&
    (error.message === 'unsupported_grant_type' || error.message === 'invalid_grant')) code = error.message;
  return response(JSON.stringify({ error: code }), status, {
    'Content-Type': 'application/json',
    ...(path === '/token' ? { Pragma: 'no-cache' } : {}),
    ...(status === 401 ? { 'WWW-Authenticate': 'Basic realm="accounts"' } : {}),
    ...(status === 429 ? { 'Retry-After': '60' } : {}),
  });
}

function requestFailure(request: Request, error: HttpError, run: string | null) {
  if (request.method === 'GET' && request.headers.get('Accept')?.includes('text/html')) {
    const html = signInProblem(new URL(request.url).pathname, error.status, error.message, { run });
    if (html) return response(html, error.status, {}, { html: true });
  }
  return formProblem(request, error.status, error.message, run) ??
    browserFallback(request, error.status, error.message, run) ?? response(error.message, error.status);
}

function failure(request: Request, error: unknown, env: Env | undefined) {
  // Never log the request, URL, upstream error, token, code, state or cookie.
  const path = new URL(request.url).pathname;
  // Run's link comes from the configured origin only, never from this request.
  const run = runHome(env?.ACCOUNT_ORIGIN);
  if (path === '/token' || path === '/introspect' || path === '/revoke') return protocolFailure(path, error);
  if (error instanceof HttpError) return requestFailure(request, error, run);
  if (error instanceof AuthError) return formProblem(request, 403, error.code, run) ??
    browserFallback(request, 403, 'request_refused') ?? response('request_refused', 403);
  if (error instanceof ProviderError) return browserFallback(request, 502, 'sign_in_unavailable', run) ?? response('sign_in_unavailable', 502);
  return browserFallback(request, 503, 'service_unavailable') ?? response('service_unavailable', 503);
}
