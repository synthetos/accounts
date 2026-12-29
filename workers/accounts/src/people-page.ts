import { peopleQuery } from './people-query.ts';
import { formHtml } from './form-html.ts';
import { Fragment, jsx as h, type JSXNode } from 'hono/jsx';
import { ROLES, type Role } from './roles.ts';
import { USERNAME_HINT } from './page.ts';
import { PEOPLE_PAGE_SIZE, type PeopleFilter, type Person, type RoleAudit, type SavedChange } from './role-store.ts';

const line = '\n    ';

function choices(selected: PeopleFilter['role'] | null) {
  return h(Fragment, null,
    selected === null && h('option', { value: '', selected: true, disabled: true }, 'Choose a role'),
    ROLES.map(role => h('option', { value: role, selected: role === selected }, role)));
}

function hidden(name: string, value: string) {
  return h('input', { type: 'hidden', name, value });
}

function reason(placeholder: string, value?: string) {
  return h('input', { name: 'reason', required: true, maxlength: '500', placeholder, value });
}

function changeForm(person: Person, csrf: string, query: string) {
  const roleLabel = 'Role for @' + person.login;
  return h('td', null,
    h('form', { method: 'post', action: '/admin/people/change' + query, class: 'role-form' }, line,
      hidden('csrf', csrf), hidden('github_id', person.githubId), line,
      hidden('revision', person.revision), line,
      h('label', null, roleLabel, h('select', { name: 'role', 'aria-label': roleLabel, required: true },
        choices(person.role), h('option', { value: 'remove' }, 'Remove access'))), line,
      h('label', null, 'Reason for @', person.login, reason('Why is access changing?')), line,
      h('button', { type: 'submit' }, 'Save')));
}

function personRow(person: Person, csrf: string | null, query: string) {
  return h('tr', null,
    h('th', { scope: 'row' }, '@', person.login, h('span', { class: 'secondary' }, person.name)),
    h('td', { 'data-label': 'GitHub ID' }, person.githubId), line,
    h('td', { 'data-label': 'Current role' }, h('span', { class: 'badge' }, person.role ?? 'No access')),
    csrf !== null && changeForm(person, csrf, query));
}

function auditRow(entry: RoleAudit) {
  const when = new Date(entry.at * 1000).toISOString().replace('T', ' ').replace('.000Z', ' UTC');
  return h('tr', null,
    h('td', { 'data-label': 'When' }, when), line,
    h('th', { scope: 'row' }, '@', entry.login, h('span', { class: 'secondary' }, entry.githubId)), line,
    h('td', { 'data-label': 'Change' }, entry.oldRole ?? 'No access', ' → ', entry.newRole ?? 'No access'), line,
    h('td', { 'data-label': 'Changed by' }, entry.actor === null ? 'System' : '@' + entry.actor),
    h('td', { 'data-label': 'Reason' }, entry.reason));
}

function pagination(search: string, { role, page }: PeopleFilter, more: boolean) {
  if (page === 1 && !more) return null;
  function link(target: number, label: string) {
    const query = peopleQuery(search, { role, page: target });
    return h('a', { href: '/admin/people' + query + '#search' }, label);
  }
  return h('nav', { class: 'people-nav', 'aria-label': 'People pages' },
    page > 1 && link(page - 1, 'Previous'), line, h('span', null, 'Page ', page), more && link(page + 1, 'Next'));
}

interface AddRetry { login: string; role: Role; reason: string; message: string; invalid: boolean }

export function retryAddPerson(csrf: string, retry: AddRetry): string {
  return formHtml(h(Fragment, null, h('a', { href: '/admin/people' }, 'Back to People'),
    h('h2', null, 'People & access'), addPerson(csrf, retry)));
}

function addPerson(csrf: string, retry?: AddRetry) {
  return h('section', null, h('h3', null, 'Add person'),
    retry ? h('p', { id: 'login-error', role: 'alert' }, h('strong', null, retry.message), ' ', USERNAME_HINT)
      : h('p', null, 'Enter a GitHub username. Choose a role and give a reason.'), line,
    h('form', { method: 'post', action: '/admin/people/add', class: 'add-form' }, hidden('csrf', csrf), line,
      h('label', null, 'GitHub username', h('input', {
        name: 'login', required: true, maxlength: '40', placeholder: '@username', autocomplete: 'off',
        ...(retry && { value: retry.login, 'aria-describedby': 'login-error', 'aria-invalid': retry.invalid ? 'true' : undefined }),
      })), line,
      h('label', null, 'Role', h('select', { name: 'role' }, choices(retry?.role ?? 'member'))), line,
      h('label', null, 'Reason', reason('Why grant access?', retry?.reason)), line,
      h('button', { type: 'submit' }, 'Add person')));
}

function searchForm(search: string, { role }: PeopleFilter) {
  return h('form', { method: 'get', action: '/admin/people', class: 'search-form' }, line,
    h('label', null, 'GitHub username or ID', h('input', {
      type: 'search', name: 'q', maxlength: '40', value: search, placeholder: '@username or GitHub ID',
    })), line,
    h('label', null, 'Current role', h('select', { name: 'role' },
      h('option', { value: '' }, 'All roles'), choices(role),
      h('option', { value: 'none', selected: role === 'none' }, 'No access'))), line,
    h('button', { type: 'submit' }, 'Search'), h('a', { href: '/admin/people' }, 'Clear'));
}

function table(caption: string, columns: string[], rows: JSXNode[], empty: string) {
  return h('div', { class: 'table-scroll people-table' }, h('table', null,
    h('caption', null, caption), line,
    h('thead', null, h('tr', null, columns.map(label => h('th', { scope: 'col' }, label)))), line,
    h('tbody', null, rows.length ? rows : h('tr', null, h('td', { colspan: columns.length }, empty)))));
}

function peopleSection(people: Person[], search: string, csrf: string | null, { filter, saved }: { filter: PeopleFilter; saved: SavedChange | null }) {
  const columns = ['Person', 'GitHub ID', 'Current role'];
  if (csrf !== null) columns.push('Change access');
  const query = peopleQuery(search, filter);
  const rows = people.slice(0, PEOPLE_PAGE_SIZE).map(person => personRow(person, csrf, query));
  return h('section', null, h('h3', { id: 'search', tabindex: '-1' }, 'People'),
    saved && h('p', { role: 'status' }, `Saved. @${saved.login}`,
      saved.role === null ? '’s access was removed. ' : ` was assigned the ${saved.role} role. `,
      h('a', { href: '#audit' }, 'View role history')),
    searchForm(search, filter), line,
    table(`Up to ${PEOPLE_PAGE_SIZE} people per page. The last admin must keep access.`, columns, rows, 'No people found.'), line,
    pagination(search, filter, people.length > PEOPLE_PAGE_SIZE));
}

function history(audit: RoleAudit[], search: string, role: PeopleFilter['role']) {
  return h('section', null, h('h3', { id: 'audit', tabindex: '-1' }, 'Role history'),
    role !== '' && h('p', { class: 'secondary' }, 'Role history ignores the role filter.'),
    table(`Latest 100${search ? ' matching' : ''} changes (UTC).`,
      ['When', 'Person', 'Change', 'Changed by', 'Reason'], audit.map(auditRow), 'No changes recorded.'));
}

export function peoplePage(people: Person[], audit: RoleAudit[], search: string,
  { csrf, filter = { role: '', page: 1 }, saved = null }: { csrf: string | null, filter?: PeopleFilter, saved?: SavedChange | null }): string {
  const content = h(Fragment, null,
    h('nav', { class: 'people-nav' }, h('a', { href: '/account' }, '← Your account'),
      h('a', { href: '#search' }, 'Search people'), h('a', { href: '#audit' }, 'Role history')),
    h('h2', null, 'People & access'), line,
    h('p', null, csrf === null ? 'You can view roles. Only admins can change them.' : 'Manage who can sign in and connect to machines.'), line,
    h('p', { class: 'secondary' }, 'Members can save their work. Testers, moderators and admins can connect. Moderators can view this page. Admins can manage access.'), line,
    csrf !== null && addPerson(csrf), peopleSection(people, search, csrf, { filter, saved }), line, history(audit, search, filter.role));
  return formHtml(content);
}
