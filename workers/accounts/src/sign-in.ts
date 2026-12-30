import type { OAuthFlow, SessionForms } from './session.ts';
import { AuthError, clearHostCookie, createPkce, hashToken, hostCookie, randomToken, readHostCookie } from '../../../packages/auth-core/src/index.ts';
import { ACCOUNT_ABSOLUTE, type Store } from './store.ts';
import { HttpError, check, returnPath, single } from './security.ts';
import { coarseClient } from './account.ts';
import { response } from './http.ts';
import { AccessRemoved } from './admission.ts';
import { page, signInProblem } from './page.ts';
import { cancelledSignIn, expiredLink, loginForm, refusedLogin } from './sign-in-page.ts';
const SESSION = '__Host-acct_sid';
const PREAUTH = '__Host-acct_oauth';
// Each pending GitHub return owns its nonce, independent of other login tabs.
const startCookie = async (csrf: string) => '__Host-acct_start_' + await hashToken(csrf);
const returnCookie = (stateHash: string) => PREAUTH + '_' + stateHash;

async function loginFields(request: Request, forms: SessionForms) {
  const cookies = request.headers.get('Cookie');
  // Refuse cookieless requests before reading a body. Only the submitted form selects the nonce.
  const candidate = cookies?.match(/(?:^|;)\s*(__Host-acct_start_[a-f0-9]{64})=/)?.[1];
  check(candidate && readHostCookie(cookies, candidate), 403);
  const body = await forms.read();
  const start = await startCookie(body.get('csrf') ?? '');
  const nonce = readHostCookie(cookies, start); check(nonce, 403);
  return { body, nonce };
}

// Inspect the continuation without spending it. Only /authorize/resume/ may consume it.
async function continuation(request: Request, path: string, store: Store, now: number) {
  if (!path.startsWith('/authorize/resume/')) return null;
  const resume = path.slice('/authorize/resume/'.length);
  const hash = await hashToken(resume);
  const nonce = readHostCookie(request.headers.get('Cookie'), '__Host-acct_authorize_' + hash);
  if (!nonce) return null;
  const nonceHash = await hashToken(nonce);
  const row = await store.peekResume(hash, nonceHash, now);
  return row && { ...row, hash, nonceHash };
}

type Continuation = Awaited<ReturnType<typeof continuation>>;

// Only /authorize stores these validated parameters. Never infer the client from the login URL.
async function runCue(flow: Continuation, oauth: OAuthFlow): Promise<string> {
  if (!flow?.runCallbacks) return '';
  try {
    const params = new URLSearchParams(await oauth.decrypt(flow.request_enc, `${flow.hash}|${flow.nonceHash}`));
    const callbacks: unknown = JSON.parse(flow.runCallbacks);
    if (single(params, 'client_id') === 'run' && Array.isArray(callbacks) && callbacks.length === 1 &&
        callbacks[0] === single(params, 'redirect_uri')) return 'Continue to Synthetos Run';
  } catch {
    // An unreadable destination must not change login or bypass the normal resume checks.
  }
  return '';
}

async function restartIfExpired(path: string, flow: Continuation, store: Store): Promise<string | null> {
  if (!path.startsWith('/authorize/resume/') || flow) return null;
  return expiredLink(await store.runHome());
}

function callbackFields(url: URL) {
  const state = single(url.searchParams, 'state');
  const cancelled = url.searchParams.has('error');
  const code = cancelled ? '' : single(url.searchParams, 'code');
  check(state.length === 43 && (cancelled || (code.length <= 1024 && !/[\s\x00-\x1f]/.test(code))));
  if (cancelled) check(single(url.searchParams, 'error') === 'access_denied');
  return { state, cancelled, code };
}

// The start cookie stays for its ten minutes: a repeated submit of the same form starts a fresh trip.
function toProvider(destination: string, stateHash: string, nonce: string) {
  return response(null, 303, { Location: destination,
    'Set-Cookie': hostCookie(returnCookie(stateHash), nonce, { sameSite: 'Lax', maxAge: 600 }) });
}

// Only refused forms get this page; the attempt limit and other failures keep their own answers.
function refusedStart(error: unknown): boolean {
  return error instanceof AuthError || (error instanceof HttpError && error.status === 403);
}

// The checked destination, or for a browser the refusal page with a way back to Run.
async function checkedForm(request: Request, store: Store, forms: SessionForms,
  { origin, action }: { origin: string; action: string }): Promise<string | Response> {
  try {
    const { body, nonce } = await loginFields(request, forms);
    const returnTo = returnPath(single(body, 'return_to'), origin);
    await forms.verify(nonce, `${action}:${returnTo}`, body);
    return returnTo;
  } catch (error) {
    if (!refusedStart(error) || !request.headers.get('Accept')?.includes('text/html')) throw error;
    return response(page(refusedLogin(await store.runHome())), 403, {}, { html: true });
  }
}

export async function signInRoutes(request: Request, store: Store, forms: SessionForms, oauth: OAuthFlow): Promise<Response | null> {
  const url = new URL(request.url);
  const { origin, callback, provider } = oauth; const { now } = forms;
  const selectAccount = url.searchParams.get('switch') === '1';
  const loginAction = selectAccount ? 'switch' : 'login';

  async function showLogin(): Promise<Response> {
    const returnTo = returnPath(url.searchParams.has('return_to') ? single(url.searchParams, 'return_to') : '/', origin);
    const flow = await continuation(request, returnTo, store, now);
    if (selectAccount || url.searchParams.has('retry')) {
      const restart = await restartIfExpired(returnTo, flow, store);
      if (restart) return response(page(restart), 400, {}, { html: true });
    }
    const nonce = randomToken();
    const csrf = await forms.token(nonce, `${loginAction}:${returnTo}`);
    const heading = await runCue(flow, oauth) || 'Sign in to Synthetos';
    return response(page(loginForm({ heading, action: selectAccount ? '/login?switch=1' : '/login' }, store.openSignup, csrf, returnTo)),
      200, { 'Set-Cookie': hostCookie(await startCookie(csrf), nonce, { sameSite: 'Lax', maxAge: 600 }) }, { html: true, loginForm: true });
  }

  async function startLogin(): Promise<Response> {
    const returnTo = await checkedForm(request, store, forms, { origin, action: loginAction });
    if (returnTo instanceof Response) return returnTo;
    await forms.limitLogin();
    const state = randomToken(); const oauthNonce = randomToken(); const pkce = await createPkce();
    const stateHash = await hashToken(state); const nonceHash = await hashToken(oauthNonce);
    const encrypted = await oauth.encrypt(pkce.verifier, `${stateHash}|${nonceHash}`);
    await store.start({ state_hash: stateHash, browser_nonce_hash: nonceHash, pkce_verifier_enc: encrypted,
      return_to: returnTo, created_at: now }, callback, now);
    return toProvider(provider.authorizeUrl(state, pkce.challenge, { selectAccount }), stateHash, oauthNonce);
  }

  async function denied(error: unknown, destination: string, name: string): Promise<Response> {
    if (!(error instanceof HttpError) || error.status !== 403 || !request.headers.get('Accept')?.includes('text/html')) throw error;
    const path = returnPath(destination, origin);
    const resume = await continuation(request, path, store, now) ? path : '';
    const html = signInProblem(url.pathname, error.status, error instanceof AccessRemoved ? 'access_removed' : error.message, { resume });
    if (!html) throw error;
    return response(html, 403, { 'Set-Cookie': clearHostCookie(name, 'Lax') }, { html: true });
  }

  async function finishLogin(): Promise<Response> {
    // OAuth callback is the protocol-mandated GET exception: nonce-bound single-use state is mandatory.
    const { state, cancelled, code } = callbackFields(url);
    const stateHash = await hashToken(state);
    const name = returnCookie(stateHash);
    const nonce = readHostCookie(request.headers.get('Cookie'), name); check(nonce, 400, 'sign_in_refused');
    const nonceHash = await hashToken(nonce);
    const flow = await store.consume(stateHash, nonceHash, callback, now);
    if (cancelled) {
      // Only a browser-bound cancellation consumes the flow or clears its cookie.
      const path = returnPath(flow.return_to, origin);
      const restart = await restartIfExpired(path, await continuation(request, path, store, now), store);
      const retry = path === '/' ? '/login' : '/login?retry=1&return_to=' + encodeURIComponent(path);
      return response(page(restart ?? cancelledSignIn(retry)), 400,
        { 'Set-Cookie': clearHostCookie(name, 'Lax') }, { html: true });
    }
    const verifier = await oauth.decrypt(flow.pkce_verifier_enc, `${stateHash}|${nonceHash}`);
    // Credential exists only during these calls; only allowlisted profile fields reach storage.
    const profile = await provider.profile(await provider.exchange(code, verifier));
    const token = randomToken();
    try {
      await store.signIn(provider.name, profile, await hashToken(token), now, flow.created_at, coarseClient(request));
    } catch (error) {
      return denied(error, flow.return_to, name);
    }
    const headers = new Headers({ Location: returnPath(flow.return_to, origin) });
    headers.append('Set-Cookie', hostCookie(SESSION, token, { sameSite: 'Lax', maxAge: ACCOUNT_ABSOLUTE }));
    headers.append('Set-Cookie', clearHostCookie(name, 'Lax'));
    return response(null, 303, headers);
  }

  if (url.pathname === '/login' && request.method === 'GET') return showLogin();
  if (url.pathname === '/login' && request.method === 'POST') return startLogin();
  if (url.pathname === '/auth/github/callback' && request.method === 'GET') return finishLogin();
  return null;
}
