import { escapeHtml as e } from './security.ts';
import { ROLES, type Role } from './roles.ts';
import { PEOPLE_PAGE_SIZE, type PeopleFilter, type Person, type RoleAudit } from './role-store.ts';

function choices(selected: Role | null): string {
  const prompt = selected === null ? '<option value="" selected disabled>Choose a role</option>' : '';
  return prompt + ROLES.map(role => `<option value="${role}"${role === selected ? ' selected' : ''}>${role}</option>`).join('');
}
function fields(csrf: string): string { return `<input type="hidden" name="csrf" value="${e(csrf)}">`; }
function personRow(person: Person, csrf: string | null, query: string): string {
  const label = e(person.login);
  const action = csrf === null ? '' : `<td><form method="post" action="/admin/people/change${e(query)}" class="role-form">
    ${fields(csrf)}<input type="hidden" name="github_id" value="${e(person.githubId)}">
    <input type="hidden" name="revision" value="${e(person.revision)}">
    <label>Role for @${label}<select name="role" aria-label="Role for @${label}" required>${choices(person.role)}<option value="remove">Remove access</option></select></label>
    <label>Reason for @${label}<input name="reason" required maxlength="500" placeholder="Why is access changing?"></label>
    <button type="submit">Save</button></form></td>`;
  return `<tr><th scope="row">@${label}<span class="secondary">${e(person.name)}</span></th><td data-label="GitHub ID">${e(person.githubId)}</td>
    <td data-label="Current role"><span class="badge">${person.role ?? 'No access'}</span></td>${action}</tr>`;
}
function auditRow(entry: RoleAudit): string {
  return `<tr><td data-label="When">${new Date(entry.at * 1000).toISOString().replace('T', ' ').replace('.000Z', ' UTC')}</td>
    <th scope="row">@${e(entry.login)}<span class="secondary">${e(entry.githubId)}</span></th>
    <td data-label="Change">${entry.oldRole ?? 'No access'} → ${entry.newRole ?? 'No access'}</td>
    <td data-label="Changed by">${entry.actor === null ? 'System' : '@' + e(entry.actor)}</td><td data-label="Reason">${e(entry.reason)}</td></tr>`;
}
export function peopleQuery(search: string, { role, page }: PeopleFilter): string {
  if (!search && !role && page === 1) return '';
  return '?' + new URLSearchParams({ q: search, role, page: String(page) }).toString();
}

function pagination(search: string, { role, page }: PeopleFilter, more: boolean): string {
  if (page === 1 && !more) return '';
  function link(target: number, label: string): string {
    return `<a href="/admin/people${e(peopleQuery(search, { role, page: target }))}#search">${label}</a>`;
  }
  return `<nav class="people-nav" aria-label="People pages">${page > 1 ? link(page - 1, 'Previous') : ''}
    <span>Page ${page}</span>${more ? link(page + 1, 'Next') : ''}</nav>`;
}

export function peoplePage(people: Person[], audit: RoleAudit[], search: string, csrf: string | null,
  filter: PeopleFilter = { role: '', page: 1 }): string {
  const query = peopleQuery(search, filter);
  const roles = ROLES.map(role => `<option value="${role}"${filter.role === role ? ' selected' : ''}>${role}</option>`).join('');
  const add = csrf === null ? '' : `<section><h3>Add person</h3><p>Enter a GitHub username. Choose a role and give a reason.</p>
    <form method="post" action="/admin/people/add" class="add-form">${fields(csrf)}
    <label>GitHub username<input name="login" required maxlength="40" placeholder="@username" autocomplete="off"></label>
    <label>Role<select name="role">${choices('member')}</select></label>
    <label>Reason<input name="reason" required maxlength="500" placeholder="Why grant access?"></label>
    <button type="submit">Add person</button></form></section>`;
  return `<nav class="people-nav"><a href="/account">← Your account</a><a href="#search">Search people</a><a href="#audit">Role history</a></nav><h2>People &amp; access</h2>
    <p>${csrf === null ? 'You can view roles. Only admins can change them.' : 'Manage who can sign in and connect to machines.'}</p>
    <p class="secondary">Members can save their work. Testers, moderators and admins can connect. Moderators can view this page. Admins can manage access.</p>
    ${add}<section><h3 id="search" tabindex="-1">People</h3><form method="get" action="/admin/people" class="search-form">
    <label>GitHub username or ID<input type="search" name="q" maxlength="40" value="${e(search)}" placeholder="@username or GitHub ID"></label>
    <label>Current role<select name="role"><option value="">All roles</option>${roles}<option value="none"${filter.role === 'none' ? ' selected' : ''}>No access</option></select></label>
    <button type="submit">Search</button><a href="/admin/people">Clear</a></form>
    <div class="table-scroll people-table"><table><caption>Up to ${PEOPLE_PAGE_SIZE} people per page. The last admin must keep access.</caption>
    <thead><tr><th scope="col">Person</th><th scope="col">GitHub ID</th><th scope="col">Current role</th>${csrf === null ? '' : '<th scope="col">Change access</th>'}</tr></thead>
    <tbody>${people.slice(0, PEOPLE_PAGE_SIZE).map(person => personRow(person, csrf, query)).join('') || `<tr><td colspan="${csrf === null ? 3 : 4}">No people found.</td></tr>`}</tbody></table></div>
    ${pagination(search, filter, people.length > PEOPLE_PAGE_SIZE)}</section>
    <section><h3 id="audit" tabindex="-1">Role history</h3><div class="table-scroll people-table"><table><caption>Latest 100${search ? ' matching' : ''} changes (UTC).</caption>
    <thead><tr><th scope="col">When</th><th scope="col">Person</th><th scope="col">Change</th><th scope="col">Changed by</th><th scope="col">Reason</th></tr></thead>
    <tbody>${audit.map(auditRow).join('') || '<tr><td colspan="5">No changes recorded.</td></tr>'}</tbody></table></div></section>`;
}
