import { CONNECT_ROLES, type Role } from './roles.ts';
import { randomToken } from '../../../packages/auth-core/src/index.ts';
import { check } from './security.ts';
import { PrimaryStore } from './primary-store.ts';
import { ACCESS_SECONDS } from './pendant-access.ts';

export interface Client { id: string; kind: 'binding' | 'confidential'; redirect_uris_json: string; secret_hash: string | null }
export interface Authorization { client: string; redirectUri: string; challenge: string; state: string; nonce: string | null; prompt: 'none' | null }
export interface Identity { provider: string; id: string; login: string }
export interface Session {
  role: Role; id: string; sub: string; name: string; client: string; auth_at: number; step_up_at: number | null;
  created_at: number; last_seen_at: number; idle_expires_at: number; abs_expires_at: number;
  device_record_id: string | null; shared_computer: number; identities_json: string;
}
const ACTIVE = `s.revoked_at IS NULL AND s.idle_expires_at>? AND s.abs_expires_at>? AND s.created_at<=? AND u.status='active' AND EXISTS(SELECT 1 FROM roles WHERE user_id=u.id)`;
const SESSION_FIELDS = `(SELECT role FROM roles WHERE user_id=u.id) AS role,s.id,u.id AS sub,u.display_name AS name,s.client,s.auth_at,s.step_up_at,
  s.created_at,s.last_seen_at,s.idle_expires_at,s.abs_expires_at,s.device_record_id,s.shared_computer,
  (SELECT json_group_array(json_object('provider',provider,'id',provider_subject,'login',login)) FROM identities WHERE user_id=u.id) AS identities_json`;
const RP_IDLE = 12 * 3600;
const RP_ABSOLUTE = 7 * 86400;
export const PENDANT_IDLE = 30 * 86400;
const PENDANT_ABSOLUTE = 90 * 86400;
// Run's PAIRED_LIFETIME_MS starts at join, which can occur up to one access
// token lifetime plus the verifier's 60 seconds of leeway after expiry.
export const PENDANT_RELAY_SECONDS = 12 * 3600 + ACCESS_SECONDS + 60;
const PHONE_GRANT = `AND length(auth_codes.nonce)>0 AND json_array_length(c.redirect_uris_json)=1
  AND c.kind='binding' AND c.secret_hash IS NULL
  AND EXISTS(SELECT 1 FROM public_clients p WHERE p.client=c.id AND p.platform=?)
  AND EXISTS(SELECT 1 FROM roles WHERE user_id=auth_codes.user_id AND role IN (${CONNECT_ROLES}))`;
const INTROSPECTION_LIMIT = 600;
const INTROSPECTION_WINDOW = 60;

/** Each instance starts with a primary read; no identity or session cache survives requests. */
export class OidcStore extends PrimaryStore {
  // Expiry and eviction prevent renewal but do not interrupt an existing link.
  async pendantSessionActive(sid:string,now:number):Promise<'active'|'revoked'> {
    if (typeof sid !== 'string' || !sid || sid.length > 128) return 'revoked';
    const row = await this.q(`SELECT s.id FROM sessions s
      JOIN public_clients p ON p.client=s.client
      JOIN oauth_clients c ON c.id=p.client AND c.kind='binding' AND c.secret_hash IS NULL
      JOIN users u ON u.id=s.user_id AND u.status='active'
      JOIN roles r ON r.user_id=u.id AND r.role IN (${CONNECT_ROLES})
      WHERE s.id=? AND s.abs_expires_at>? AND (s.revoked_at IS NULL OR s.revoke_reason='evicted')`,
    sid,now-PENDANT_RELAY_SECONDS).first();
    return row ? 'active' : 'revoked';
  }

  async publicClient(id: string, redirectUri: string) {
    const row = await this.q(`SELECT c.id,c.kind,c.secret_hash,c.redirect_uris_json,p.platform
      FROM oauth_clients c JOIN public_clients p ON p.client=c.id WHERE c.id=?`, id)
      .first<Client & { platform: 'android' | 'ios' }>();
    if (!row || row.id !== id || id === 'run' || id === 'accounts') return null;
    if (row.kind !== 'binding' || row.secret_hash !== null) return null;
    const callbacks: unknown = JSON.parse(row.redirect_uris_json);
    if (!Array.isArray(callbacks) || callbacks.length !== 1) return null;
    const [callback] = callbacks;
    if (!validCallback(callback)) return null;
    // Compare the exact registered spelling, including path and query.
    // Parsing is only for checking HTTPS and excluding credentials and fragments.
    if (callback !== redirectUri) return null;
    return row;
  }

  client(id: string): Promise<Client | null> {
    return this.q(`SELECT id,kind,redirect_uris_json,secret_hash FROM oauth_clients WHERE id=?
      AND NOT EXISTS (SELECT 1 FROM public_clients WHERE client=oauth_clients.id)`, id).first<Client>();
  }
  async limitIntrospection(client: string, now: number): Promise<void> {
    const row = await this.q(`INSERT INTO introspection_rate_limits(client,window_start,attempts) VALUES (?,?,1)
      ON CONFLICT(client) DO UPDATE SET
      attempts=CASE WHEN window_start<=? THEN 1 ELSE MIN(attempts+1,?) END,
      window_start=CASE WHEN window_start<=? THEN excluded.window_start ELSE window_start END
      RETURNING attempts`, client, now, now - INTROSPECTION_WINDOW, INTROSPECTION_LIMIT + 1, now - INTROSPECTION_WINDOW).first<{ attempts: number }>();
    check(row !== null && row.attempts <= INTROSPECTION_LIMIT, 429, 'try_again_later');
  }
  async introspect(hash: string, client: string, now: number): Promise<Session | null> {
    // Always take the same primary UPDATE + SELECT path, including unknown tokens.
    // The guarded UPDATE writes at most once per five minutes and cannot revive a session.
    await this.q(`UPDATE sessions SET last_seen_at=?,idle_expires_at=MIN(?+CASE WHEN shared_computer=1 THEN 3600 ELSE ? END,abs_expires_at)
      WHERE token_hash=? AND client=? AND revoked_at IS NULL AND idle_expires_at>? AND abs_expires_at>?
      AND created_at<=? AND last_seen_at<=?
      AND EXISTS(SELECT 1 FROM users WHERE id=sessions.user_id AND status='active')`,
    now, now, RP_IDLE, hash, client, now, now, now, now - 300).run();
    return this.read(hash, client, now);
  }
  async startResume(hash: string, nonce: string, encrypted: string, now: number): Promise<void> {
    await this.db.batch([
      this.q(`DELETE FROM authorization_requests WHERE resume_hash IN
        (SELECT resume_hash FROM authorization_requests WHERE expires_at<=? ORDER BY expires_at LIMIT 100)`, now),
      this.q('INSERT INTO authorization_requests(resume_hash,browser_nonce_hash,request_enc,created_at,expires_at) VALUES (?,?,?,?,?)', hash, nonce, encrypted, now, now + 600),
    ]);
  }
  async consumeResume(hash: string, nonce: string, now: number): Promise<string> {
    const row = await this.q(`UPDATE authorization_requests SET used_at=? WHERE resume_hash=? AND browser_nonce_hash=?
      AND used_at IS NULL AND created_at<=? AND expires_at>? RETURNING request_enc`, now, hash, nonce, now, now).first<{ request_enc: string }>();
    check(row !== null); return row.request_enc;
  }
  async issue(codeHash: string, accountHash: string, request: Authorization, now: number): Promise<void> {
    const results = await this.db.batch([
      this.q(`INSERT INTO auth_codes(code_hash,user_id,client,redirect_uri,code_challenge,auth_at,expires_at,nonce,origin_session_id,step_up_at)
      SELECT ?,s.user_id,?,?,?,s.auth_at,?,?,s.id,s.step_up_at FROM sessions s JOIN users u ON u.id=s.user_id
      WHERE s.token_hash=? AND s.client='accounts' AND ${ACTIVE}
      AND EXISTS(SELECT 1 FROM oauth_clients c,json_each(c.redirect_uris_json) r WHERE c.id=? AND r.type='text' AND r.value=?)`,
    codeHash, request.client, request.redirectUri, request.challenge, now + 60, request.nonce, accountHash, now, now, now, request.client, request.redirectUri),
      this.q(`INSERT INTO security_audit(id,user_id,at,session_id,client,event,detail_json)
        SELECT ?,user_id,?,origin_session_id,client,'authorization.code_issued',json_object('auth_at',auth_at)
        FROM auth_codes WHERE code_hash=?`, `aud_${randomToken()}`, now, codeHash),
    ]);
    check(results[0]?.meta.changes === 1 && results[1]?.meta.changes === 1, 403, 'authorization_refused');
  }
  private phoneReplay(input:{codeHash:string;client:string;redirectUri:string;challenge:string}, attempt:string, now:number) {
    const audit = 'aud_'+randomToken();
    return [
      this.q(`INSERT INTO security_audit(id,user_id,at,session_id,client,event)
        SELECT ?,s.user_id,?,s.id,s.client,'session.code_replay'
        FROM auth_codes c JOIN sessions s ON s.id=c.redemption_id AND s.user_id=c.user_id AND s.client=c.client
        WHERE c.code_hash=? AND c.used_at IS NOT NULL AND c.redemption_id<>?
          AND c.client=? AND c.redirect_uri=? AND c.code_challenge=?
          AND (s.revoked_at IS NULL OR s.revoke_reason='evicted')`,
      audit,now,input.codeHash,attempt,input.client,input.redirectUri,input.challenge),
      this.q(`UPDATE sessions SET revoked_at=MAX(created_at,?),revoke_reason='code_replay'
        WHERE id=(SELECT session_id FROM security_audit WHERE id=?)`,now,audit),
    ];
  }

  private evictPhone(id:string, now:number) {
    // Only a newly inserted session can select victims. Keep it even when timestamps tie.
    return this.q(`UPDATE sessions SET revoked_at=?,revoke_reason='evicted' WHERE id IN (
      SELECT s.id FROM sessions s JOIN public_clients p ON p.client=s.client
      WHERE s.user_id=(SELECT user_id FROM sessions WHERE id=?) AND s.id<>?
        AND s.revoked_at IS NULL AND s.idle_expires_at>? AND s.abs_expires_at>?
      ORDER BY s.last_seen_at DESC,s.id DESC LIMIT -1 OFFSET 7)`, now,id,id,now,now);
  }
  async redeem(input: { codeHash: string; challenge: string; client: string; kind: string; secretHash: string | null;
    platform?: 'android' | 'ios';
    redirectUri: string; device: string | null; shared: boolean; tokenHash: string }, now: number): Promise<Session & { nonce: string | null }> {
    // A phone code keeps its original session id across renewals. A fresh id
    // distinguishes this grant from a replay in the same second.
    const id = `ses_${randomToken()}`;
    const attempt = input.platform ? id : randomToken();
    const idle = input.platform ? PENDANT_IDLE : input.shared ? 3600 : RP_IDLE;
    const absolute = input.platform ? PENDANT_ABSOLUTE : RP_ABSOLUTE;
    const result = await this.db.batch([
      this.q(`UPDATE auth_codes SET used_at=?,redemption_id=? WHERE code_hash=? AND client=? AND redirect_uri=? AND code_challenge=?
        AND used_at IS NULL AND expires_at>? AND auth_at<=? AND origin_session_id IN
        (SELECT s.id FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.client='accounts' AND ${ACTIVE} AND s.user_id=auth_codes.user_id)
        AND EXISTS(SELECT 1 FROM oauth_clients c,json_each(c.redirect_uris_json) r WHERE c.id=auth_codes.client
          AND c.kind=? AND c.secret_hash IS ? AND r.type='text' AND r.value=auth_codes.redirect_uri
          ${input.platform ? PHONE_GRANT : ''})`,
      now, attempt, input.codeHash, input.client, input.redirectUri, input.challenge, now, now, now, now, now,
      input.kind, input.secretHash, ...(input.platform ? [input.platform] : [])),
      // A unique attempt marker, not used_at=now: two exchanges in the same second cannot both mint sessions.
      this.q(`INSERT INTO sessions(token_hash,id,user_id,client,device_record_id,created_at,last_seen_at,idle_expires_at,abs_expires_at,auth_at,shared_computer,step_up_at,sign_in_identity_id,ua_summary,country)
        SELECT ?,?,user_id,client,?,?,?,?,?,auth_at,?,step_up_at,(SELECT sign_in_identity_id FROM sessions WHERE id=auth_codes.origin_session_id),
        (SELECT ua_summary FROM sessions WHERE id=auth_codes.origin_session_id),(SELECT country FROM sessions WHERE id=auth_codes.origin_session_id) FROM auth_codes WHERE redemption_id=?`,
      input.tokenHash, id, input.device, now, now, now + idle, now + absolute, input.shared ? 1 : 0, attempt),
      ...(input.platform ? [this.evictPhone(id,now),...this.phoneReplay(input,attempt,now)] : []),
      this.q(`INSERT INTO security_audit(id,user_id,at,session_id,client,event)
        SELECT ?,user_id,?,id,client,'session.created' FROM sessions WHERE id=?`, `aud_${randomToken()}`, now, id),
    ]);
    check(result[0]?.meta.changes === 1 && result[1]?.meta.changes === 1, 400, 'invalid_grant');
    const row = await this.q(`SELECT ${SESSION_FIELDS},c.nonce FROM sessions s JOIN users u ON u.id=s.user_id
      JOIN auth_codes c ON c.redemption_id=? WHERE s.id=? AND ${ACTIVE}`, attempt, id, now, now, now).first<Session & { nonce: string | null }>();
    check(row !== null, 400, 'invalid_grant'); return row;
  }
  private read(hash: string, client: string, now: number): Promise<Session | null> {
    return this.q(`SELECT ${SESSION_FIELDS} FROM sessions s JOIN users u ON u.id=s.user_id
      WHERE s.token_hash=? AND s.client=? AND ${ACTIVE}`, hash, client, now, now, now).first<Session>();
  }
  async validate(hash: string, client: string, now: number): Promise<Session | null> {
    const row = await this.read(hash, client, now);
    if (row === null || now - row.last_seen_at < 300) return row;
    await this.q(`UPDATE sessions SET last_seen_at=?,idle_expires_at=MIN(?,abs_expires_at)
      WHERE token_hash=? AND client=? AND revoked_at IS NULL AND idle_expires_at>? AND abs_expires_at>? AND last_seen_at<=?
      AND EXISTS(SELECT 1 FROM users WHERE id=sessions.user_id AND status='active')`,
    now, now + (row.shared_computer ? 3600 : RP_IDLE), hash, client, now, now, now - 300).run();
    return this.read(hash, client, now);
  }
  async list(hash: string, client: string, now: number): Promise<unknown[]> {
    const row = await this.q(`SELECT (SELECT json_group_array(json_object('id',id,'client',client,'createdAt',created_at,
      'lastSeenAt',last_seen_at,'absoluteExpiresAt',abs_expires_at,'deviceRecordId',device_record_id,'sharedComputer',shared_computer))
      FROM (SELECT * FROM sessions WHERE user_id=s.user_id AND client=s.client AND revoked_at IS NULL AND idle_expires_at>?
        AND abs_expires_at>? ORDER BY created_at DESC,id LIMIT 100)) AS items
      FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token_hash=? AND s.client=? AND ${ACTIVE}`,
    now, now, hash, client, now, now, now).first<{ items: string }>();
    check(row !== null, 401, 'invalid_session'); return JSON.parse(row.items) as unknown[];
  }
  async revoke(hash: string, client: string, all: boolean, now: number): Promise<void> {
    const audit = `aud_${randomToken()}`;
    const results = await this.db.batch([
      this.q(`INSERT INTO security_audit(id,user_id,at,session_id,client,event)
        SELECT ?,s.user_id,?,s.id,s.client,? FROM sessions s JOIN users u ON u.id=s.user_id
        WHERE s.token_hash=? AND s.client=? AND ${ACTIVE}`, audit, now, all ? 'sessions.revoked' : 'session.revoked', hash, client, now, now, now),
      this.q(`UPDATE sessions SET revoked_at=?,revoke_reason='user_revoked' WHERE revoked_at IS NULL AND client=?
        AND user_id=(SELECT user_id FROM security_audit WHERE id=?) AND (?=1 OR token_hash=?)`, now, client, audit, all ? 1 : 0, hash),
    ]);
    check(results[0]?.meta.changes === 1, 401, 'invalid_session');
  }
  async requestDeletion(hash: string, client: string, now: number): Promise<void> {
    const audit = `aud_${randomToken()}`;
    const results = await this.db.batch([
      this.q(`INSERT INTO security_audit(id,user_id,at,session_id,client,event)
        SELECT ?,s.user_id,?,s.id,s.client,'account.deletion_requested' FROM sessions s JOIN users u ON u.id=s.user_id
        WHERE s.token_hash=? AND s.client=? AND ${ACTIVE} AND s.step_up_at>? AND s.step_up_at<=?`,
      audit, now, hash, client, now, now, now, now - 600, now),
      this.q(`UPDATE users SET status='deleting',deletion_requested_at=? WHERE id=(SELECT user_id FROM security_audit WHERE id=?)`, now, audit),
      this.q(`INSERT INTO deletion_jobs(user_id,product,next_at) SELECT a.user_id,c.id,? FROM security_audit a CROSS JOIN oauth_clients c
        WHERE a.id=? AND (c.kind='confidential' OR c.id='run') ON CONFLICT(user_id,product) DO NOTHING`, now, audit),
      this.q(`UPDATE sessions SET revoked_at=?,revoke_reason='account_deletion' WHERE revoked_at IS NULL
        AND user_id=(SELECT user_id FROM security_audit WHERE id=?)`, now, audit),
    ]);
    check(results[0]?.meta.changes === 1, 403, 'step_up_required');
  }
}

function validCallback(value: unknown): value is string {
  if (typeof value !== 'string' || !URL.canParse(value)) return false;
  const url = new URL(value);
  return url.protocol === 'https:' && !url.username && !url.password && !url.hash;
}
