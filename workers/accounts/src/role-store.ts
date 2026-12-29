import { randomToken } from '../../../packages/auth-core/src/index.ts';
import type { ProviderProfile } from '../../../packages/idp/src/index.ts';
import { check, HttpError, userId } from './security.ts';
import { PrimaryStore } from './primary-store.ts';
import type { Statement } from './store.ts';
import type { Role } from './roles.ts';

export const PEOPLE_PAGE_SIZE = 25;
export interface PeopleFilter { role: Role | 'none' | ''; page: number }
export interface Person { id: string; login: string; githubId: string; name: string; revision: string; role: Role | null }
export interface SavedChange { login: string; role: Role | null }
export interface RoleAudit { actor: string | null; login: string; githubId: string; oldRole: Role | null; newRole: Role | null; reason: string; at: number }
// The indexed audit history is append-only, including removal and regrant in the same second.
const REVISION = '(SELECT CAST(count(*) AS TEXT) FROM role_audit WHERE user_id=u.id)';
const ADMIN = `EXISTS(SELECT 1 FROM sessions s JOIN users u ON u.id=s.user_id JOIN roles r ON r.user_id=u.id
  WHERE s.token_hash=? AND s.client='accounts' AND s.revoked_at IS NULL AND s.idle_expires_at>?
  AND s.abs_expires_at>? AND u.status='active' AND r.role='admin')`;

interface RoleChange {
  target: string;
  role: Role | null;
  reason: string;
  now: number;
  source: ProviderProfile | string;
}

export class RoleStore extends PrimaryStore {
  async people(search: string, { role, page }: PeopleFilter = { role: '', page: 1 }): Promise<Person[]> {
    // Use an inner join for a specific role so SQLite can start at roles_by_role.
    const assigned = role !== '' && role !== 'none';
    const filter = assigned ? 'AND r.role=?' : role === 'none' ? 'AND r.user_id IS NULL' : '';
    const row = await this.q(`SELECT json_group_array(json_object('id',id,'login',login,'githubId',provider_subject,
      'name',display_name,'role',role,'revision',revision)) AS items FROM (
      SELECT u.id,i.login,i.provider_subject,u.display_name,r.role,${REVISION} AS revision FROM users u JOIN identities i ON i.user_id=u.id
      ${assigned ? 'JOIN' : 'LEFT JOIN'} roles r ON r.user_id=u.id WHERE i.provider='github' AND u.status='active' ${filter}
      AND (?='' OR instr(lower(i.login),lower(?))>0 OR i.provider_subject=?)
      ORDER BY lower(i.login),i.provider_subject LIMIT ? OFFSET ?)`,
    ...(assigned ? [role] : []), search, search, search, PEOPLE_PAGE_SIZE + 1, (page - 1) * PEOPLE_PAGE_SIZE).first<{ items: string }>();
    return JSON.parse(row?.items ?? '[]') as Person[];
  }
  async audit(search: string): Promise<RoleAudit[]> {
    const row = await this.q(`SELECT json_group_array(json_object('actor',actor,'login',login,'githubId',github_id,
      'oldRole',old_role,'newRole',new_role,'reason',reason,'at',at)) AS items FROM (
      SELECT a.*,COALESCE(i.login,a.github_id) AS login,
        COALESCE((SELECT login FROM identities WHERE user_id=a.actor_id AND provider='github' ORDER BY linked_at LIMIT 1),a.actor_id) AS actor
      FROM role_audit a LEFT JOIN identities i ON i.provider='github' AND i.provider_subject=a.github_id
      WHERE ?='' OR instr(lower(i.login),lower(?))>0 OR a.github_id=? ORDER BY a.at DESC,a.rowid DESC LIMIT 100)`,
    search, search, search).first<{ items: string }>();
    return JSON.parse(row?.items ?? '[]') as RoleAudit[];
  }
  async confirmsChange(id: string, actor: string, now: number): Promise<SavedChange | null> {
    // A removal preserves the original receipt. A different current role contradicts it.
    return this.q(`SELECT COALESCE(i.login,a.github_id) AS login, a.new_role AS role
      FROM role_audit a LEFT JOIN identities i ON i.provider='github' AND i.provider_subject=a.github_id
      WHERE a.id=? AND a.actor_id=? AND a.at BETWEEN ? AND ?
      AND NOT EXISTS (SELECT 1 FROM roles r WHERE r.user_id=a.user_id AND r.role IS NOT a.new_role)`,
    id, actor, now - 60, now).first<SavedChange>();
  }

  async removedSelf(id: string, actor: string): Promise<boolean> {
    return await this.q(`SELECT id FROM role_audit WHERE id=? AND actor_id=? AND user_id=actor_id
      AND new_role IS NULL`, id, actor).first() !== null;
  }

  // Match the committed target user, including changes through a linked GitHub identity.
  async selfDemotion(id: string, actor: string, now: number): Promise<Role | null> {
    const row = await this.q(`SELECT new_role AS role FROM role_audit
      WHERE id=? AND actor_id=? AND user_id=actor_id AND old_role='admin'
        AND new_role IN ('member','tester') AND at BETWEEN ? AND ?`, id, actor, now - 60, now)
      .first<{ role: Role }>();
    return row?.role ?? null;
  }

  async change(hash: string, { target, role, reason, now, source }: RoleChange): Promise<string> {
    const profile = typeof source === 'string' ? null : source;
    const revision = typeof source === 'string' ? source : null;
    const audit = `rol_${randomToken()}`;
    const statements = profile ? this.provision(hash, profile, now) : [];
    statements.push(
      this.q(`INSERT INTO role_audit(id,actor_id,user_id,github_id,old_role,new_role,reason,at)
        SELECT ?,s.user_id,u.id,i.provider_subject,r.role,?,?,? FROM users u JOIN identities i ON i.user_id=u.id
        LEFT JOIN roles r ON r.user_id=u.id JOIN sessions s ON s.token_hash=?
        WHERE i.provider='github' AND i.provider_subject=? AND u.status='active' AND r.role IS NOT ?
        AND (CASE WHEN ? IS NULL THEN r.user_id IS NULL ELSE ${REVISION}=? END) AND ${ADMIN}`,
      audit, role, reason, now, hash, target, role, revision, revision, hash, now, now),
      this.q(`INSERT INTO roles(user_id,role,granted_by,granted_at)
        SELECT user_id,new_role,actor_id,at FROM role_audit WHERE id=? AND new_role IS NOT NULL
        ON CONFLICT(user_id) DO UPDATE SET role=excluded.role,granted_by=excluded.granted_by,granted_at=excluded.granted_at`, audit),
      this.q(`DELETE FROM roles WHERE user_id=(SELECT user_id FROM role_audit WHERE id=? AND new_role IS NULL)`, audit),
      this.q(`UPDATE sessions SET revoked_at=MAX(?,created_at),revoke_reason='access_removed' WHERE revoked_at IS NULL
        AND user_id=(SELECT user_id FROM role_audit WHERE id=? AND new_role IS NULL)`, now, audit),
    );
    let results;
    try { results = await this.db.batch(statements); } catch (error) {
      if (error instanceof Error && error.message.includes('last_admin')) throw new HttpError(409, 'The last administrator cannot be removed or demoted.');
      throw error;
    }
    if (results[profile ? 2 : 0]?.meta.changes === 1) return audit;
    // Only classify a rejected write here. The audit INSERT enforces both guards atomically.
    const current = await this.q(`SELECT r.role,${REVISION} AS revision FROM users u JOIN identities i ON i.user_id=u.id
      LEFT JOIN roles r ON r.user_id=u.id WHERE i.provider='github' AND i.provider_subject=?`, target)
      .first<{ role: Role | null; revision: string }>();
    check(!profile || !current?.role, 409, 'This person already has access, change it in their row.');
    check(profile || current?.revision === revision, 409, 'This changed since you loaded the page. Refresh and try again.');
    throw new HttpError(409, 'No change made. Refresh the people page and try again.');
  }
  private provision(hash: string, profile: ProviderProfile, now: number): Statement[] {
    const candidate = userId(now);
    return [
      this.q(`INSERT INTO users(id,display_name,avatar_url,created_at) SELECT ?,?,?,? WHERE ${ADMIN}
        AND NOT EXISTS(SELECT 1 FROM identities WHERE provider='github' AND provider_subject=?)`,
      candidate, profile.displayName, profile.avatarUrl, now, hash, now, now, profile.subject),
      this.q(`INSERT INTO identities(id,user_id,provider,provider_subject,login,linked_at)
        SELECT ?,?,'github',?,?,? WHERE EXISTS(SELECT 1 FROM users WHERE id=?)`,
      `idn_${randomToken()}`, candidate, profile.subject, profile.login, now, candidate),
    ];
  }
}
