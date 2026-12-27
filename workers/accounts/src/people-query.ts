import { check } from './security.ts';
import { isRole } from './roles.ts';
import type { PeopleFilter } from './role-store.ts';

export function savedChange(url: URL): string | null {
  const ids = url.searchParams.getAll('saved');
  const id = ids[0];
  return ids.length === 1 && id && /^rol_[\w-]{43}$/.test(id) ? id : null;
}

export function peopleQuery(search: string, { role, page }: PeopleFilter): string {
  if (!search && !role && page === 1) return '';
  return '?' + new URLSearchParams({ q: search, role, page: String(page) }).toString();
}

export function directoryFilter(url: URL) {
  const search = (url.searchParams.get('q') ?? '').replace(/^@/, '').trim();
  check(url.searchParams.getAll('q').length <= 1 && search.length <= 39 && /^[a-zA-Z0-9-]*$/.test(search));
  const role = url.searchParams.get('role') ?? '';
  const page = url.searchParams.get('page') ?? '1';
  check(url.searchParams.getAll('role').length <= 1 && (role === '' || role === 'none' || isRole(role)));
  check(url.searchParams.getAll('page').length <= 1 && /^[1-9][0-9]{0,8}$/.test(page));
  const filter = { role, page: Number(page) } as const;
  return { search, filter };
}

// A rejected form may have failed before directory validation. Never replay the raw query.
export function peopleReturnQuery(request: Request): string {
  const url = new URL(request.url);
  if (url.pathname !== '/admin/people/change') return '';
  try {
    const { search, filter } = directoryFilter(url);
    return peopleQuery(search, filter);
  } catch {
    return '';
  }
}
