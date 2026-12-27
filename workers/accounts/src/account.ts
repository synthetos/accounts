import { assertFormMutation, clearHostCookie, createFormToken, createPkce, hashToken, hostCookie, randomToken, readHostCookie } from '../../../packages/auth-core/src/index.ts';
import type { IdentityProvider } from '../../../packages/idp/src/index.ts';
import type { Env } from './app.ts';
import { AccountStore } from './account-store.ts';
import { Store, type AccountSession } from './store.ts';
import { check, escapeHtml, keyedHash, key, readBody, seal, single, unseal } from './security.ts';

const routes: Readonly<Record<string, string>> = { '/account/step-up': 'step_up', '/account/identities/link': 'link',
    '/account/identities/unlink': 'unlink', '/account/sessions/revoke': 'revoke', '/account/sessions/revoke-all': 'revoke_all',
    '/account/export': 'export', '/account/delete': 'delete' };
const SID = '__Host-acct_sid';
const NONCE = '__Host-acct_manage';
export interface AccountResponse { body: string | null; status: number; headers?: HeadersInit; html?: boolean; form?: boolean }
const redirect = (headers: Record<string, string> = {}): AccountResponse => ({ body: null, status: 303, headers: { Location: '/account', ...headers } });
function labelTime(seconds: number): string { return new Date(seconds * 1000).toISOString().replace('T', ' ').replace('.000Z', ' UTC'); }
export function coarseClient(request: Request): { device: string; country: string | null } {
  const ua = request.headers.get('User-Agent') ?? '';
  const browser = /Edg\//.test(ua) ? 'Edge' : /Chrome\//.test(ua) ? 'Chrome' : /Firefox\//.test(ua) ? 'Firefox' : /Safari\//.test(ua) ? 'Safari' : 'Other browser';
  const os = /Android/.test(ua) ? 'Android' : /iPhone|iPad/.test(ua) ? 'iOS' : /Windows/.test(ua) ? 'Windows' : /Macintosh|Mac OS/.test(ua) ? 'macOS' : /Linux/.test(ua) ? 'Linux' : 'unknown OS';
  const country = request.headers.get('CF-IPCountry');
  return { device: `${browser} on ${os}`, country: country && country.length === 2 && /^[A-Z]+$/.test(country) && country !== 'XX' ? country : null };
}

export async function account(request: Request, env: Env, provider: IdentityProvider, now: number, formKey: CryptoKey, stateKey: CryptoKey, clock: () => number): Promise<AccountResponse | null> {
  const url = new URL(request.url);
  if (!['/', '/account', '/auth/github/callback'].includes(url.pathname) && !url.pathname.startsWith('/account/')) return null;
  check(env.IDENTITY && env.ACCOUNT_ORIGIN && env.RATE_KEY, 503, 'service_unavailable');
  const db = new AccountStore(env.IDENTITY);
  const token = readHostCookie(request.headers.get('Cookie'), SID);
  const hash = token ? await hashToken(token) : null;
  if (url.pathname === '/auth/github/callback') {
    if (request.method !== 'GET') return null;
    const state = single(url.searchParams, 'state'); check(state.length === 43);
    const stateHash = await hashToken(state);
    if (await db.peek(stateHash) === null) return null; // Ordinary sign-in is handled separately.
    check(hash !== null, 403, 'verification_refused');
    const nonce = readHostCookie(request.headers.get('Cookie'), NONCE); check(nonce, 403, 'verification_refused');
    const nonceHash = await hashToken(nonce);
    const flow = await db.consume(hash, stateHash, nonceHash, now);
    const headers = new Headers({ 'Set-Cookie': clearHostCookie(NONCE, 'Lax') });
    if (url.searchParams.has('error')) {
      check(single(url.searchParams, 'error') === 'access_denied');
      return { body: '<p>Verification was cancelled. <a href="/account">Return to your account</a>.</p>', status: 400, headers, html: true };
    }
    const code = single(url.searchParams, 'code'); check(code.length <= 1024 && !/[\s\x00-\x1f]/.test(code));
    const verifier = await unseal(flow.pkce_verifier_enc, stateKey, `${env.ACCOUNT_ORIGIN}|management|${flow.purpose}|${flow.session_id}|${stateHash}|${nonceHash}`);
    const profile = await provider.profile(await provider.exchange(code, verifier));
    const finishedAt = clock();
    check(Number.isSafeInteger(finishedAt) && finishedAt >= now && finishedAt < flow.created_at + 600, 403, 'verification_refused');
    if (flow.purpose === 'step_up') {
      const accepted = await db.finishStepUp(hash, flow, provider.name, profile.subject, finishedAt);
      if (!accepted) {
        headers.append('Set-Cookie', clearHostCookie(SID, 'Lax'));
        return { body: '<p>That GitHub account is not linked to this account. This session has been signed out. <a href="/login">Sign in again</a>.</p>', status: 403, headers, html: true };
      }
    } else {
      await db.finishLink(hash, flow, provider.name, profile, finishedAt);
    }
    headers.set('Location', '/account');
    return { body: null, status: 303, headers };
  }
  const session = hash ? await new Store(env.IDENTITY).validate(hash, now) : null;
  if (session === null || hash === null) {
    const headers = { Location: '/login', 'Set-Cookie': clearHostCookie(SID, 'Lax') };
    if (request.method === 'GET') return { body: null, status: 303, headers };
    return { body: '<p>Your session has ended. No changes were made. <a href="/login">Sign in again</a>.</p>',
      status: 401, headers, html: true };
  }
  if (request.method === 'GET') {
    if (url.pathname === '/account/sessions/confirm') return confirmSignOut(session.id, now, formKey);
    if (url.pathname === '/' || url.pathname === '/account') return accountPage(db, hash, now, session, formKey);
    return { body: 'Not found.', status: 404 };
  }
  const action = routes[url.pathname];
  if (request.method !== 'POST' || !action) return { body: 'Not found.', status: 404 };
  const body = new URLSearchParams(await readBody(request, 4096));
  const target = action === 'revoke' ? single(body, 'session') : action === 'unlink' ? single(body, 'identity') : null;
  if (target !== null) check(target.length <= 100 && !/[\s\x00-\x1f]/.test(target));
  for (const name of body.keys()) check(['csrf', ...(action === 'revoke' ? ['session'] : action === 'unlink' ? ['identity'] : [])].includes(name) && body.getAll(name).length === 1);
  await assertFormMutation(request, env.ACCOUNT_ORIGIN, formKey, session.id, target === null ? action : `${action}:${target}`, single(body, 'csrf'), now);
  if (action === 'revoke' || action === 'revoke_all') {
    await db.revoke(hash, target, now);
    return redirect(target === null || target === session.id ? { 'Set-Cookie': clearHostCookie(SID, 'Lax') } : {});
  }
  if (action !== 'step_up') await db.requireFresh(hash, now);
  if (action === 'export' || action === 'delete') return { body: '<p>This feature is not available yet. <a href="/account">Return to your account</a>.</p>', status: 501, html: true };
  if (action === 'unlink') {
    check(target !== null); await db.unlink(hash, target, now);
    const active = await new Store(env.IDENTITY).validate(hash, now);
    return redirect(active === null ? { 'Set-Cookie': clearHostCookie(SID, 'Lax') } : {});
  }
  const purpose = action === 'step_up' ? 'step_up' : 'link';
  await new Store(env.IDENTITY).rateLimit(await keyedHash(`management:${session.id}`, await key(env.RATE_KEY, 'HMAC')), now);
  const state = randomToken(); const nonce = randomToken(); const pkce = await createPkce();
  const stateHash = await hashToken(state); const nonceHash = await hashToken(nonce);
  const encrypted = await seal(pkce.verifier, stateKey, `${env.ACCOUNT_ORIGIN}|management|${purpose}|${session.id}|${stateHash}|${nonceHash}`);
  await db.start(hash, stateHash, nonceHash, encrypted, purpose, now);
  const destination = provider.authorizeUrl(state, pkce.challenge, { selectAccount: true });
  // A hyperlink avoids Chromium's form-action check on a form submission's redirect chain.
  // This response has no form and uses no-referrer; /account never gains a GitHub form-action exception.
  return { status: 200, html: true, headers: { 'Set-Cookie': hostCookie(NONCE, nonce, { sameSite: 'Lax', maxAge: 600 }) },
    body: `<p>${purpose === 'step_up' ? 'Choose a GitHub account already linked to this Synthetos account to verify your identity.' : 'Choose the GitHub account you want to link. It must not belong to another Synthetos account.'}</p><p><a href="${escapeHtml(destination)}" rel="noreferrer">Continue to GitHub</a></p><p><a href="/account">Back to account</a></p>` };
}

async function accountPage(db: AccountStore, hash: string, now: number, session: AccountSession, formKey: CryptoKey): Promise<AccountResponse> {
  const dashboard = await db.dashboard(hash, now);
  const fresh = dashboard.step_up_at !== null && dashboard.step_up_at > now - 600 && dashboard.step_up_at <= now;
  const form = accountForm(session.id, now, formKey);
  const identities = await Promise.all(dashboard.identities.map(async (identity) => `<li>${identity.provider === 'github' ? 'GitHub' : escapeHtml(identity.provider)}: @${escapeHtml(identity.login)} (ID ${escapeHtml(identity.subject)})${await form('/account/identities/unlink', `unlink:${identity.id}`, `Unlink ${identity.login}`, { name: 'identity', value: identity.id }, !fresh || dashboard.identities.length < 2)}</li>`));
  const sessions = await Promise.all(dashboard.sessions.map(async entry => {
    const app = entry.client === 'run' ? 'Run' : entry.client === 'accounts' ? 'Accounts' : entry.client;
    const current = entry.id === session.id ? ' <span class="current">This session</span>' : '';
    const device = entry.device || 'Unknown device';
    const label = entry.id === session.id ? 'Sign out of this session' : `Sign out of ${app} on ${device}. Last used ${labelTime(entry.seen)}`;
    const revoke = await form('/account/sessions/revoke', `revoke:${entry.id}`, 'Sign out', { name: 'session', value: entry.id }, false, label);
    return `<tr><th scope="row">${escapeHtml(app)}${current}</th><td data-label="Device">${escapeHtml(device)}</td><td data-label="Last used">${labelTime(entry.seen)}</td>
      <td data-label="Signed in">${labelTime(entry.created)}</td><td data-label="Country">${escapeHtml(entry.country ?? 'Not recorded')}</td><td>${revoke}</td></tr>`;
  }));
  const admin = session.role === 'admin' || session.role === 'moderator' ? '<a href="/admin/people">People &amp; access</a>' : '';
  return { status: 200, html: true, form: true, body: `<div class="dashboard">
    <div class="profile"><span>Signed in as <strong>${escapeHtml(dashboard.name)}</strong></span>${admin}</div>
    <section class="sessions" aria-labelledby="sessions-title">
      <div class="session-head"><div><h2 id="sessions-title">Active sessions</h2>
      <p>Each row is a separate sign-in. Sign out of any session you don’t recognize.</p></div>
      <a class="all-sessions" href="/account/sessions/confirm">Sign out everywhere</a></div>
      <a class="skip-sessions" href="#settings">Skip to account settings</a>
      <div class="table-scroll" role="region" aria-label="Active sessions" tabindex="0"><table><thead><tr><th scope="col">App</th><th scope="col">Device</th><th scope="col">Last used</th><th scope="col">Signed in</th><th scope="col">Country</th><th scope="col">Action</th></tr></thead><tbody>${sessions.join('')}</tbody></table></div>
      ${sessions.length === 100 ? '<p>Showing this session and up to 99 others by last use.</p>' : ''}
      <p class="secondary">Signing out does not stop a running machine. Pause, Stop and recovery controls remain available.</p>
    </section>
    <div class="settings" id="settings" tabindex="-1">
      <details><summary>Linked accounts</summary><ul>${identities.join('')}</ul>
        <p>${fresh ? 'Identity verified. You can manage links for ten minutes after verification.' : 'Verify with GitHub to change your linked accounts.'}</p>
        <div class="actions">${await form('/account/step-up', 'step_up', 'Verify with GitHub')}
        ${await form('/account/identities/link', 'link', 'Link another GitHub account', undefined, !fresh)}</div>
        <p>Keep at least one account linked. Linking does not merge accounts.</p>
      </details>
      <details><summary>Your data</summary>
        <p>Data export and account deletion are not available yet.</p>
        <div class="actions">${await form('/account/export', 'export', 'Request data export', undefined, true)}${await form('/account/delete', 'delete', 'Delete account', undefined, true)}</div>
        <p>We keep security audit records for at least one year. Posts on GitHub stay there.</p>
      </details>
    </div></div>` };
}

function accountForm(sessionId: string, now: number, formKey: CryptoKey) {
  return async (path: string, action: string, button: string, field?: { name: string; value: string }, disabled = false, label?: string): Promise<string> => {
    const csrf = await createFormToken(formKey, sessionId, action, now);
    return `<form method="post" action="${path}"><input type="hidden" name="csrf" value="${escapeHtml(csrf)}">${field ? `<input type="hidden" name="${field.name}" value="${escapeHtml(field.value)}">` : ''}<button type="submit"${label ? ` aria-label="${escapeHtml(label)}"` : ''}${disabled ? ' disabled' : ''}>${escapeHtml(button)}</button></form>`;
  };
}

async function confirmSignOut(sessionId: string, now: number, formKey: CryptoKey): Promise<AccountResponse> {
  const form = accountForm(sessionId, now, formKey);
  return { status: 200, html: true, form: true, body: `<section class="confirm-signout">
    <h2>Sign out everywhere?</h2>
    <p>You’ll sign out of Run and Synthetos Accounts on every device. Your other Synthetos sessions will end too.</p>
    <p>Signing out does not stop a running machine.</p>
    <div class="actions"><a href="/account">Cancel</a>${await form('/account/sessions/revoke-all', 'revoke_all', 'Sign out everywhere')}</div>
  </section>` };
}
