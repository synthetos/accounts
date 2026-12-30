import { formHtml } from './form-html.ts';
import { Fragment, jsx, type JSXNode } from 'hono/jsx';
import { createFormToken } from '../../../packages/auth-core/src/index.ts';
import type { AccountResponse } from './account.ts';
import type { Dashboard } from './account-store.ts';
import type { AccountSession } from './store.ts';

function formPage(node: JSXNode): AccountResponse {
  const body = formHtml(node);
  return { status: 200, html: true, form: true, body };
}

/** run: Run's fixed home (run-home.ts), offered beside "Sign in again" so a restart never strands someone here. */
export function accountMessage(message: string, login = false, run: string | null = null): string {
  const link = login ? jsx('a', { href: '/login' }, 'Sign in again') : jsx('a', { href: '/account' }, 'Your account');
  return String(jsx('p', null, message, ' ', link, '.', login && run && [' ', jsx('a', { href: run }, 'Open Run'), '.']));
}

export function continueToGitHub(purpose: 'step_up' | 'link', destination: string): string {
  const message = purpose === 'step_up'
    ? 'Verify your identity with GitHub. Choose an account linked to this Synthetos account.'
    : 'Choose the GitHub account you want to link. It must not belong to another Synthetos account.';
  return String(jsx(Fragment, null,
    jsx('p', null, message),
    jsx('p', null, jsx('a', { href: destination, rel: 'noreferrer' }, 'Continue to GitHub')),
    jsx('p', null, jsx('a', { href: '/account' }, 'Your account'))));
}

interface FormOptions {
  field?: { name: 'identity' | 'session'; value: string };
  disabled?: boolean;
  label?: string;
}

function accountForm(sessionId: string, now: number, formKey: CryptoKey) {
  return async (path: string, action: string, button: string, options: FormOptions = {}) => {
    const csrf = await createFormToken(formKey, sessionId, action, now);
    const { field, label, disabled } = options;
    return jsx('form', { method: 'post', action: path },
      jsx('input', { type: 'hidden', name: 'csrf', value: csrf }),
      field && jsx('input', { type: 'hidden', name: field.name, value: field.value }),
      jsx('button', { type: 'submit', 'aria-label': label, disabled }, button));
  };
}

type Form = ReturnType<typeof accountForm>;

function labelTime(seconds: number): string {
  return new Date(seconds * 1000).toISOString().replace('T', ' ').replace('.000Z', ' UTC');
}

function appLabel(client:string) {
  switch (client) {
    case 'run': return 'Run';
    case 'accounts': return 'Accounts';
    case 'run-pendant-android': return 'Run pendant (Android)';
    case 'run-pendant-ios': return 'Run pendant (iPhone)';
    default: return client;
  }
}

async function sessionRow(entry: Dashboard['sessions'][number], sessionId: string, form: Form) {
  const app = appLabel(entry.client);
  const current = entry.id === sessionId;
  const device = entry.device || 'Unknown device';
  const action = current ? 'Sign out of this session' : `Sign out of ${app} on ${device}. Last used ${labelTime(entry.seen)}`;
  const country = entry.country ?? 'Not recorded';
  const state = entry.state ? ` ${entry.state}.` : '';
  const label = `${action}.${state} Country: ${country}. Signed in ${labelTime(entry.created)}`;
  const revoke = await form('/account/sessions/revoke', `revoke:${entry.id}`, 'Sign out', {
    field: { name: 'session', value: entry.id }, label,
  });
  return jsx('tr', null,
    jsx('th', { scope: 'row' }, app, current && [' ', jsx('span', { class: 'current' }, 'This session')],
      entry.state && [' ', jsx('span', null, entry.state)]),
    jsx('td', { 'data-label': 'Device' }, device),
    jsx('td', { 'data-label': 'Last used' }, labelTime(entry.seen)), '\n      ',
    jsx('td', { 'data-label': 'Signed in' }, labelTime(entry.created)),
    jsx('td', { 'data-label': 'Country' }, country),
    jsx('td', null, revoke));
}

const indent = '\n      ';
const nested = '\n        ';

function sessionPanel(rows: JSXNode[]) {
  const columns = ['App', 'Device', 'Last used', 'Signed in', 'Country', 'Action'];
  return jsx('section', { class: 'sessions', 'aria-labelledby': 'sessions-title' }, indent,
    jsx('div', { class: 'session-head' },
      jsx('div', null, jsx('h2', { id: 'sessions-title' }, 'Active sessions'), indent,
        jsx('p', null, 'Sign out of any session you don’t recognize.')), indent,
      jsx('a', { class: 'all-sessions', href: '/account/sessions/confirm' }, 'Sign out everywhere')), indent,
    jsx('a', { class: 'skip-sessions', href: '#settings' }, 'Skip to account settings'), indent,
    jsx('div', { class: 'table-scroll', role: 'region', 'aria-label': 'Session list', tabindex: '0' },
      jsx('table', null,
        jsx('thead', null, jsx('tr', null, columns.map(title => jsx('th', { scope: 'col' }, title)))),
        jsx('tbody', null, rows))), indent,
    rows.length === 100 && jsx('p', null, 'This session is first. Below are up to 99 others, most recent first.'), indent,
    jsx('p', { class: 'secondary' }, 'Signing out does not stop a running machine. Pause, Stop and recovery controls remain available.'),
    '\n    ');
}

async function settings(identities: JSXNode[], fresh: boolean, form: Form) {
  return jsx('div', { class: 'settings', id: 'settings', tabindex: '-1' }, indent,
    jsx('details', null, jsx('summary', null, 'Linked accounts'), jsx('ul', null, identities), nested,
      jsx('p', null, fresh ? 'Identity verified. You can link or unlink accounts for ten minutes after verification.'
        : 'Verify with GitHub to change your linked accounts.'), nested,
      jsx('div', { class: 'actions' },
        await form('/account/step-up', 'step_up', 'Verify with GitHub'), nested,
        await form('/account/identities/link', 'link', 'Link another GitHub account', { disabled: !fresh })), nested,
      jsx('p', null, 'Keep at least one account linked. Linking does not merge accounts.'), indent), indent,
    jsx('details', null, jsx('summary', null, 'Your data'), nested,
      jsx('p', null, 'You can’t export your data or delete your account yet.'), nested,
      jsx('div', { class: 'actions' },
        await form('/account/export', 'export', 'Request data export', { disabled: true }),
        await form('/account/delete', 'delete', 'Delete account', { disabled: true })), nested,
      jsx('p', null, 'We keep records of security events for at least one year. Posts on GitHub stay there.'), indent),
    '\n    ');
}

/** dashboard.run: Run's fixed home (run-home.ts), or null when this environment has none. */
export async function accountPage(dashboard: Dashboard & { roleChanged: boolean; run?: string | null }, now: number, session: AccountSession,
  formKey: CryptoKey): Promise<AccountResponse> {
  const run = dashboard.run ?? null;
  const fresh = dashboard.step_up_at !== null && dashboard.step_up_at > now - 600 && dashboard.step_up_at <= now;
  const form = accountForm(session.id, now, formKey);
  const identities = await Promise.all(dashboard.identities.map(async identity =>
    jsx('li', null, identity.provider === 'github' ? 'GitHub' : identity.provider, ': @', identity.login, ' (ID ', identity.subject, ')',
      await form('/account/identities/unlink', `unlink:${identity.id}`, `Unlink ${identity.login}`, {
        field: { name: 'identity', value: identity.id }, disabled: !fresh || dashboard.identities.length < 2,
      }))));
  const sessions = await Promise.all(dashboard.sessions.map(entry => sessionRow(entry, session.id, form)));
  const admin = session.role === 'admin' || session.role === 'moderator';
  const people = jsx('a', { href: '/admin/people' }, 'People & access');
  return formPage(jsx('div', { class: 'dashboard' }, '\n    ',
    jsx('div', { class: 'profile' }, jsx('span', null, 'Signed in as ', jsx('strong', null, dashboard.name)),
      run ? jsx('span', { class: 'profile-links' }, admin && people, jsx('a', { href: run }, 'Open Run')) : admin && people), '\n    ',
    dashboard.roleChanged && jsx('p', { role: 'status' }, 'Your role is now ', session.role, '.'),
    sessionPanel(sessions), '\n    ', await settings(identities, fresh, form)));
}

export async function confirmSignOut(sessionId: string, now: number, formKey: CryptoKey): Promise<AccountResponse> {
  const form = accountForm(sessionId, now, formKey);
  return formPage(jsx('section', { class: 'confirm-signout' }, '\n    ',
    jsx('h2', null, 'Sign out everywhere?'), '\n    ',
    jsx('p', null, 'You’ll sign out of Run and Synthetos Accounts on every device. Your other Synthetos sessions will end too.'), '\n    ',
    jsx('p', null, 'Signing out does not stop a running machine.'), '\n    ',
    jsx('div', { class: 'actions' }, jsx('a', { href: '/account' }, 'Cancel'),
      await form('/account/sessions/revoke-all', 'revoke_all', 'Sign out everywhere')), '\n  '));
}
