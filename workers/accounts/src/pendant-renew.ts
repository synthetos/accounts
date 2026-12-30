import { hashToken, randomToken } from '../../../packages/auth-core/src/index.ts';
import { PrimaryStore } from './primary-store.ts';
import { check } from './security.ts';
import { PENDANT_IDLE } from './oidc-store.ts';
import { CONNECT_ROLES } from './roles.ts';
import { phoneFailure } from './store.ts';

const WEEK = 7 * 86400;
const WINDOW = 600;
const GRACE = 60;
const LIMIT = 10;
const ACTIVE = `client=? AND revoked_at IS NULL AND idle_expires_at>? AND abs_expires_at>? AND created_at<=?
  AND EXISTS(SELECT 1 FROM users JOIN roles ON roles.user_id=users.id
    WHERE users.id=sessions.user_id AND users.status='active' AND roles.role IN (${CONNECT_ROLES}))
  AND EXISTS(SELECT 1 FROM public_clients p JOIN oauth_clients c ON c.id=p.client
    WHERE p.client=sessions.client AND c.kind='binding' AND c.secret_hash IS NULL)`;
const COUNT = `(SELECT COUNT(*) FROM refresh_retired r WHERE r.session_id=sessions.id AND r.retired_at>?)`;
const MATCH = `(token_hash=? OR id=(SELECT session_id FROM refresh_retired WHERE token_hash=? AND retired_at>?))`;
type Rotation = { hash:string; next:string; client:string; now:number };

export class PhoneRenewals extends PrimaryStore {
  async revoke(client:string, token:string, now:number, address:string) {
    const hash = await hashToken(token);
    const audit = 'aud_'+randomToken();
    await this.db.batch([
      this.q(`INSERT INTO security_audit(id,user_id,at,session_id,client,event)
        SELECT ?,user_id,?,id,client,'session.revoked' FROM sessions
        WHERE ${MATCH} AND client=? AND (revoked_at IS NULL OR revoke_reason='evicted')
          AND EXISTS(SELECT 1 FROM public_clients WHERE client=sessions.client)`,
      audit,now,hash,hash,now-WEEK,client),
      this.q(`UPDATE sessions SET revoked_at=?,revoke_reason='user_revoked'
        WHERE id=(SELECT session_id FROM security_audit WHERE id=?)`,now,audit),
      ...phoneFailure(this.db,address,now,audit),
    ]);
  }

  private rotate({hash,next,client,now}:Rotation) {
    // Only presentation of the current hash starts a new grace window. Once
    // that happens, the older predecessor is reachable only as retired.
    return this.q(`UPDATE sessions SET token_hash=?, last_seen_at=?, idle_expires_at=MIN(abs_expires_at,?),
      prev_token_hash=CASE WHEN token_hash=? THEN token_hash ELSE prev_token_hash END,
      rotated_at=CASE WHEN token_hash=? THEN ? ELSE rotated_at END, successor_used=0
      WHERE (token_hash=? OR prev_token_hash=?) AND ${ACTIVE}
        AND CASE WHEN token_hash=? THEN ${COUNT}<? ELSE successor_used=0 AND rotated_at>? END`,
    next,now,now+PENDANT_IDLE,hash,hash,now,hash,hash,client,now,now,now,hash,now-WINDOW,LIMIT,now-GRACE);
  }

  private reuse({hash,next,client,now}:Rotation, audit:string) {
    return this.q(`INSERT INTO security_audit(id,user_id,at,session_id,client,event)
      SELECT ?,user_id,?,id,client,'session.refresh_reuse' FROM sessions
      WHERE id=(SELECT session_id FROM refresh_retired WHERE token_hash=? AND retired_at>?)
        AND token_hash<>? AND ${ACTIVE}`,
    audit,now,hash,now-WEEK,next,client,now,now,now);
  }

  async renew(client:string, presented:string, now:number) {
    const refresh = randomToken();
    const hash = await hashToken(presented);
    const next = await hashToken(refresh);
    const input = {client,hash,next,now};
    const audit = 'aud_'+randomToken();
    // Only a current hash is budgeted. A successful grace rotation writes
    // next, excluding it from reuse. Every other retired hash revokes before 429.
    const [changed,reused] = await this.db.batch([
      this.rotate(input),
      this.reuse(input,audit),
      this.q(`UPDATE sessions SET revoked_at=?,revoke_reason='refresh_reuse'
        WHERE id=(SELECT session_id FROM security_audit WHERE id=?)`,now,audit),
      this.q(`DELETE FROM refresh_retired WHERE token_hash IN
        (SELECT token_hash FROM refresh_retired WHERE retired_at<=? ORDER BY retired_at LIMIT 100)
        AND EXISTS(SELECT 1 FROM sessions WHERE token_hash=?)`,now-WEEK,next),
    ]);
    check(!reused?.meta.changes,400,'invalid_grant');
    if (!changed?.meta.changes) {
      const spent = await this.q(`SELECT 1 FROM sessions WHERE token_hash=? AND ${ACTIVE} AND ${COUNT}>=?`,
        hash,client,now,now,now,now-WINDOW,LIMIT).first();
      check(!spent,429,'rate_limited');
      check(false,400,'invalid_grant');
    }
    // Another grace request may have retired our replacement before this read.
    const row = await this.q(`SELECT id AS sid,user_id AS sub,client FROM sessions WHERE ${MATCH} AND ${ACTIVE}`,
      next,next,now-WEEK,client,now,now,now).first<{sid:string;sub:string;client:string}>();
    check(row,400,'invalid_grant');
    return {...row,refresh};
  }
}
