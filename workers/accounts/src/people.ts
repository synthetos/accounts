import { clearHostCookie, createFormToken, hashToken, readHostCookie } from '../../../packages/auth-core/src/index.ts';
import type { ProviderProfile } from '../../../packages/idp/src/index.ts';
import type { Env } from './app.ts';
import type { Guards } from './middleware/guards.ts';
import { noticeCard } from './page.ts';
import { expiredForm, type AccountResponse } from './account.ts';
import { Store, type AccountSession } from './store.ts';
import { RoleStore } from './role-store.ts';
import { isRole } from './roles.ts';
import { check, HttpError, single } from './security.ts';
import { githubPerson } from './github-person.ts';
import { peoplePage, retryAddPerson } from './people-page.ts';
import { peopleQuery, directoryFilter, savedChange } from './people-query.ts';

import { REASON_LIMIT } from './middleware/body.ts';

interface PeopleOptions {
  readonly now: number;
  readonly formKey: CryptoKey;
  readonly guards: Guards;
}

function isPeopleForm(request: Request, path: string): boolean {
  return request.method === 'POST' && ['/admin/people/add', '/admin/people/change'].includes(path);
}

function wantsHtml(request: Request): boolean {
  return request.headers.get('Accept')?.includes('text/html') === true;
}

async function needsRecovery(request: Request, store: Store, hash: string | null, now: number): Promise<boolean> {
  if (!wantsHtml(request)) return false;
  if (!isPeopleForm(request, new URL(request.url).pathname)) return false;
  return hash === null || store.expiredSession(hash, now);
}

function directoryLocation(query: string, receipt: string | null) {
  const base = '/admin/people' + query;
  return receipt ? base + (query ? '&' : '?') + 'saved=' + receipt + '#search' : base + '#search';
}

export async function people(request: Request, env: Env, { now, formKey, guards }: PeopleOptions,
  lookup: (login: string) => Promise<ProviderProfile> = githubPerson): Promise<AccountResponse | null> {
  const url = new URL(request.url);
  if (url.pathname !== '/admin/people' && !url.pathname.startsWith('/admin/people/')) return null;
  check(env.IDENTITY && env.ACCOUNT_ORIGIN, 503, 'service_unavailable');
  const token = readHostCookie(request.headers.get('Cookie'), '__Host-acct_sid');
  const hash = token ? await hashToken(token) : null;
  const sessions = new Store(env.IDENTITY);
  const session = hash ? await sessions.validate(hash, now) : null;
  if (!session && await needsRecovery(request, sessions, hash, now)) return expiredForm(env);
  check(session && hash && (session.role === 'admin' || session.role === 'moderator'), 403, 'Access denied.');
  const store = new RoleStore(env.IDENTITY);
  if (url.pathname === '/admin/people' && request.method === 'GET') {
    return directory(url, store, session, { now, formKey });
  }
  check(session.role === 'admin', 403, 'Access denied.');
  if (!isPeopleForm(request, url.pathname)) return { status: 404, body: 'Not found.' };
  return save(url, store, { hash, session, now, guards, browser: wantsHtml(request) }, lookup);
}

async function directory(url: URL, store: RoleStore, session: AccountSession,
  { now, formKey }: Pick<PeopleOptions, 'now' | 'formKey'>): Promise<AccountResponse> {
  const { search, filter } = directoryFilter(url);
  const receipt = savedChange(url);
  const rows = await store.people(search, filter);
  if (!rows.length && filter.page > 1) {
    // A role change can empty the last page. Bound stale bookmarks to one redirect.
    const previous = { ...filter, page: filter.page - 1 };
    if (previous.page > 1 && !(await store.people(search, previous)).length) previous.page = 1;
    return { status: 303, body: null, headers: { Location: directoryLocation(peopleQuery(search, previous), receipt) } };
  }
  const csrf = session.role === 'admin' ? await createFormToken(formKey, session.id, 'people', now) : null;
  const saved = receipt === null ? null : await store.confirmsChange(receipt, session.user_id, now);
  return { status: 200, html: true, form: true,
    body: peoplePage(rows, await store.audit(search), search, { csrf, filter, saved }) };
}

interface ChangeContext {
  browser: boolean;
  hash: string;
  session: AccountSession;
  now: number;
  guards: Guards;
}

function mayLoseDirectoryAccess(add: boolean, role: string | null) {
  return !add && (role === 'member' || role === 'tester');
}

function changeReason(body: URLSearchParams): string {
  const reason = single(body, 'reason').trim();
  check(reason.length > 0 && reason.length <= REASON_LIMIT && !/[\x00-\x1f\x7f]/.test(reason));
  return reason;
}

function requestedRole(body: URLSearchParams, add: boolean) {
  const value = single(body, 'role');
  if (!add && value === 'remove') return null;
  check(isRole(value));
  return value;
}

function addError(body: URLSearchParams, status: number, message: string): AccountResponse {
  const role = single(body, 'role');
  check(isRole(role));
  return { status, html: true, form: true, body: retryAddPerson(single(body, 'csrf'), {
    login: single(body, 'login'), role, reason: single(body, 'reason'), message, invalid: status !== 502,
  }) };
}

async function lookupAdd(body: URLSearchParams, { guards, session, browser }: ChangeContext,
  lookup: (login: string) => Promise<ProviderProfile>): Promise<ProviderProfile | AccountResponse> {
  const login = single(body, 'login').replace(/^@/, '');
  const valid = /^[a-zA-Z0-9-]{1,39}$/.test(login);
  if (!valid && browser) return addError(body, 400, 'Check the GitHub username.');
  check(valid);
  await guards.rate.people(session.id);
  try { return await lookup(login); }
  catch (error) {
    if (!browser) throw error;
    if (error instanceof HttpError && error.status === 404) return addError(body, 404, 'GitHub user not found.');
    if (error instanceof TypeError || error instanceof SyntaxError || (error instanceof HttpError && error.status === 502)) {
      return addError(body, 502, 'GitHub lookup unavailable. Try again later.');
    }
    throw error;
  }
}

async function save(url: URL, store: RoleStore, context: ChangeContext,
  lookup: (login: string) => Promise<ProviderProfile>): Promise<AccountResponse> {
  const { hash, session, now, guards } = context;
  const add = url.pathname.endsWith('/add');
  const body = new URLSearchParams(await guards.body('people'));
  const allowed = ['csrf', 'role', 'reason', ...(add ? ['login'] : ['github_id', 'revision'])];
  for (const name of body.keys()) check(allowed.includes(name) && body.getAll(name).length === 1);
  await guards.form(session.id, 'people', body);
  const { search, filter } = directoryFilter(url);
  const query = add ? '' : peopleQuery(search, filter);
  const role = requestedRole(body, add);
  const reason = changeReason(body);
  let target: string; let profile: ProviderProfile | undefined;
  if (add) {
    const result = await lookupAdd(body, context, lookup);
    if (!('subject' in result)) return result;
    profile = result; target = profile.subject;
  } else { target = single(body, 'github_id'); }
  check(/^[1-9][0-9]{0,15}$/.test(target) && Number.isSafeInteger(Number(target)));
  const receipt = await store.change(hash, { target, role, reason, now, source: profile ?? single(body, 'revision') });
  if (role === null && await store.removedSelf(receipt, session.user_id)) {
    return { status: 200, html: true, body: noticeCard('Saved', 'You removed your access and are signed out.'),
      headers: { 'Set-Cookie': clearHostCookie('__Host-acct_sid', 'Lax') } };
  }
  if (mayLoseDirectoryAccess(add, role) && await store.selfDemotion(receipt, session.user_id, now)) {
    return { status: 303, body: null, headers: { Location: '/account?saved=' + receipt } };
  }
  return { status: 303, body: null, headers: { Location: directoryLocation(query, receipt) } };
}
