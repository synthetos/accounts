import { clearHostCookie, createPkce, hashToken, hostCookie, randomToken, readHostCookie } from '../../../packages/auth-core/src/index.ts';
import type { OAuthFlow, SessionForms } from './session.ts';
import type { Env } from './app.ts';
import { RoleStore } from './role-store.ts';
import { savedChange } from './people-query.ts';
import { AccountStore } from './account-store.ts';
import { accountMessage, accountPage, confirmSignOut, continueToGitHub } from './account-page.ts';
import { Store, type AccountSession } from './store.ts';
import { check, single } from './security.ts';
import { runHome } from './run-home.ts';

const routes: Readonly<Record<string, string>> = { '/account/step-up': 'step_up', '/account/identities/link': 'link',
    '/account/identities/unlink': 'unlink', '/account/sessions/revoke': 'revoke', '/account/sessions/revoke-all': 'revoke_all',
    '/account/export': 'export', '/account/delete': 'delete' };
const SID = '__Host-acct_sid';
const managementCookie = (stateHash: string) => '__Host-acct_manage_' + stateHash;
export interface AccountResponse { body: string | null; status: number; headers?: HeadersInit; html?: boolean; form?: boolean }
const redirect = (headers: Record<string, string> = {}): AccountResponse => ({ body: null, status: 303, headers: { Location: '/account', ...headers } });
export function expiredForm(env: Env): AccountResponse {
  return { body: accountMessage('Your session has ended. No changes were made.', true, runHome(env.ACCOUNT_ORIGIN)),
    status: 401, headers: { Location: '/login', 'Set-Cookie': clearHostCookie(SID, 'Lax') }, html: true };
}

export function coarseClient(request: Request): { device: string; country: string | null } {
  const ua = request.headers.get('User-Agent') ?? '';
  const browser = /Edg\//.test(ua) ? 'Edge' : /Chrome\//.test(ua) ? 'Chrome' : /Firefox\//.test(ua) ? 'Firefox' : /Safari\//.test(ua) ? 'Safari' : 'Other browser';
  const os = /Android/.test(ua) ? 'Android' : /iPhone|iPad/.test(ua) ? 'iOS' : /Windows/.test(ua) ? 'Windows' : /Macintosh|Mac OS/.test(ua) ? 'macOS' : /Linux/.test(ua) ? 'Linux' : 'unknown OS';
  const country = request.headers.get('CF-IPCountry');
  return { device: `${browser} on ${os}`, country: country && country.length === 2 && /^[A-Z]+$/.test(country) && country !== 'XX' ? country : null };
}

type AccountEnv = Required<Pick<Env, 'IDENTITY' | 'ACCOUNT_ORIGIN' | 'RATE_KEY'>>;

function checkAccountEnv(env: Env): asserts env is AccountEnv {
  check(env.IDENTITY && env.ACCOUNT_ORIGIN && env.RATE_KEY, 503, 'service_unavailable');
}

async function showRoleChange(url: URL, db: AccountEnv['IDENTITY'], session: AccountSession, now: number) {
  const receipt = url.pathname === '/account' ? savedChange(url) : null;
  if (!receipt) return false;
  return await new RoleStore(db).selfDemotion(receipt, session.user_id, now) === session.role;
}

export async function account(request: Request, env: Env, forms: SessionForms, oauth: OAuthFlow): Promise<AccountResponse | null> {
  const { now, formKey } = forms;
  const url = new URL(request.url);
  if (!['/', '/account', '/auth/github/callback'].includes(url.pathname) && !url.pathname.startsWith('/account/')) return null;
  checkAccountEnv(env);
  const db = new AccountStore(env.IDENTITY);
  const token = readHostCookie(request.headers.get('Cookie'), SID);
  const hash = token ? await hashToken(token) : null;
  const actions = accountActions(db, env, forms, oauth);
  if (url.pathname === '/auth/github/callback') return actions.managementCallback(request, url, hash);
  const session = hash ? await new Store(env.IDENTITY).validate(hash, now) : null;
  if (session === null || hash === null) {
    if (request.method === 'GET') return redirect({ Location: '/login', 'Set-Cookie': clearHostCookie(SID, 'Lax') });
    return expiredForm(env);
  }
  if (request.method === 'GET') {
    if (url.pathname === '/account/sessions/confirm') return confirmSignOut(session.id, now, formKey);
    if (url.pathname === '/' || url.pathname === '/account') {
      const dashboard = await db.dashboard(hash, now);
      const roleChanged = await showRoleChange(url, env.IDENTITY, session, now);
      return accountPage({ ...dashboard, roleChanged, run: runHome(env.ACCOUNT_ORIGIN) }, now, session, formKey);
    }
    return { body: 'Not found.', status: 404 };
  }
  const action = routes[url.pathname];
  if (request.method !== 'POST' || !action) return { body: 'Not found.', status: 404 };
  return actions.mutateAccount(hash, session, action);
}

async function verifiedTarget(forms: SessionForms, session: AccountSession, action: string): Promise<string | null> {
  const body = await forms.read();
  const target = action === 'revoke' ? single(body, 'session') : action === 'unlink' ? single(body, 'identity') : null;
  if (target !== null) check(target.length <= 100 && !/[\s\x00-\x1f]/.test(target));
  for (const name of body.keys()) check(['csrf', ...(action === 'revoke' ? ['session'] : action === 'unlink' ? ['identity'] : [])].includes(name) && body.getAll(name).length === 1);
  await forms.verify(session.id, target === null ? action : `${action}:${target}`, body);
  return target;
}

function accountActions(db: AccountStore, env: AccountEnv, forms: SessionForms, oauth: OAuthFlow) {
  const { now } = forms;
  const { provider } = oauth;

  async function managementCallback(request: Request, url: URL, hash: string | null): Promise<AccountResponse | null> {
    if (request.method !== 'GET') return null;
    const state = single(url.searchParams, 'state'); check(state.length === 43);
    const stateHash = await hashToken(state);
    if (await db.peek(stateHash) === null) return null; // Ordinary sign-in is handled separately.
    check(hash !== null, 403, 'verification_refused');
    const nonce = readHostCookie(request.headers.get('Cookie'), managementCookie(stateHash)); check(nonce, 403, 'verification_refused');
    const nonceHash = await hashToken(nonce);
    const flow = await db.consume(hash, stateHash, nonceHash, now);
    const headers = new Headers({ 'Set-Cookie': clearHostCookie(managementCookie(stateHash), 'Lax') });
    if (url.searchParams.has('error')) {
      check(single(url.searchParams, 'error') === 'access_denied');
      return { body: accountMessage('Verification was cancelled.'), status: 400, headers, html: true };
    }
    const code = single(url.searchParams, 'code'); check(code.length <= 1024 && !/[\s\x00-\x1f]/.test(code));
    const verifier = await oauth.decrypt(flow.pkce_verifier_enc, `management|${flow.purpose}|${flow.session_id}|${stateHash}|${nonceHash}`);
    const profile = await provider.profile(await provider.exchange(code, verifier));
    const finishedAt = oauth.verifiedAt(now, flow.created_at);
    if (flow.purpose === 'step_up') {
      const accepted = await db.finishStepUp(hash, flow, provider.name, profile.subject, finishedAt);
      if (!accepted) {
        headers.append('Set-Cookie', clearHostCookie(SID, 'Lax'));
        return { body: accountMessage('That GitHub account isn’t linked to this Synthetos account. We signed you out of this session.', true,
          runHome(env.ACCOUNT_ORIGIN)), status: 403, headers, html: true };
      }
    } else {
      await db.finishLink(hash, flow, provider.name, profile, finishedAt);
    }
    headers.set('Location', '/account');
    return { body: null, status: 303, headers };
  }

  async function mutateAccount(hash: string, session: AccountSession, action: string): Promise<AccountResponse> {
    const target = await verifiedTarget(forms, session, action);
    if (action === 'revoke' || action === 'revoke_all') {
      await db.revoke(hash, target, now);
      return redirect(target === null || target === session.id ? { 'Set-Cookie': clearHostCookie(SID, 'Lax') } : {});
    }
    if (action !== 'step_up') await db.requireFresh(hash, now);
    if (action === 'export' || action === 'delete') return { body: accountMessage('This feature is not available yet.'), status: 501, html: true };
    if (action === 'unlink') {
      check(target !== null); await db.unlink(hash, target, now);
      const active = await new Store(env.IDENTITY).validate(hash, now);
      return redirect(active === null ? { 'Set-Cookie': clearHostCookie(SID, 'Lax') } : {});
    }
    return startVerification(hash, session, action === 'step_up' ? 'step_up' : 'link');
  }

  async function startVerification(hash: string, session: AccountSession, purpose: 'step_up' | 'link'): Promise<AccountResponse> {
    await forms.limitManagement(session.id);
    const state = randomToken(); const nonce = randomToken(); const pkce = await createPkce();
    const stateHash = await hashToken(state); const nonceHash = await hashToken(nonce);
    const encrypted = await oauth.encrypt(pkce.verifier, `management|${purpose}|${session.id}|${stateHash}|${nonceHash}`);
    await db.start(hash, stateHash, nonceHash, encrypted, purpose, now);
    const destination = provider.authorizeUrl(state, pkce.challenge, { selectAccount: true });
    // A hyperlink avoids Chromium's form-action check on a form submission's redirect chain.
    // This response has no form and uses no-referrer; /account never gains a GitHub form-action exception.
    return { status: 200, html: true, headers: { 'Set-Cookie': hostCookie(managementCookie(stateHash), nonce, { sameSite: 'Lax', maxAge: 600 }) },
      body: continueToGitHub(purpose, destination) };
  }

  return { managementCallback, mutateAccount };
}
