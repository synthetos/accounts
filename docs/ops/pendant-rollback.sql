-- Remove the Run pendant phone clients. Run this BEFORE rolling the Worker back to any version
-- without public clients (before AC2), so the old Worker never sees them as ordinary binding clients.
-- Not part of any deploy. Apply it to the matching database with wrangler d1 execute --file.
-- Every statement is safe to stop after, and the whole file is safe to run again. If the last
-- statement fails because a phone signed in meanwhile, run the file again.
-- Only secret-less binding rows with these ids are touched. A confidential client is never touched.
-- 1. Remove the callbacks first: from here on no phone can start a sign-in or exchange a code.
UPDATE oauth_clients SET redirect_uris_json='[]'
  WHERE id IN ('run-pendant-android','run-pendant-ios') AND kind='binding' AND secret_hash IS NULL;

-- 2. Revoke their sessions, including evicted ones that could still answer the relay.
UPDATE sessions SET revoked_at=MAX(created_at,CAST(strftime('%s','now') AS INTEGER)),revoke_reason='pendant_rollback'
  WHERE client IN (SELECT id FROM oauth_clients WHERE id IN ('run-pendant-android','run-pendant-ios') AND kind='binding')
    AND (revoked_at IS NULL OR revoke_reason='evicted');

-- 3. Record each revocation once. The session rows themselves are deleted below.
INSERT INTO security_audit(id,user_id,at,session_id,client,event)
SELECT 'aud_'||lower(hex(randomblob(16))),s.user_id,s.revoked_at,s.id,s.client,'session.pendant_rollback' FROM sessions s
  WHERE s.revoke_reason='pendant_rollback'
    AND s.client IN (SELECT id FROM oauth_clients WHERE id IN ('run-pendant-android','run-pendant-ios') AND kind='binding')
    AND NOT EXISTS (SELECT 1 FROM security_audit a WHERE a.session_id=s.id AND a.event='session.pendant_rollback');

-- 4. Remove what still points at the phone clients.
DELETE FROM auth_codes
  WHERE client IN (SELECT id FROM oauth_clients WHERE id IN ('run-pendant-android','run-pendant-ios') AND kind='binding');

DELETE FROM auth_requests
  WHERE client IN (SELECT id FROM oauth_clients WHERE id IN ('run-pendant-android','run-pendant-ios') AND kind='binding');

DELETE FROM deletion_jobs
  WHERE product IN (SELECT id FROM oauth_clients WHERE id IN ('run-pendant-android','run-pendant-ios') AND kind='binding');

DELETE FROM sessions
  WHERE client IN (SELECT id FROM oauth_clients WHERE id IN ('run-pendant-android','run-pendant-ios') AND kind='binding');

-- 5. Delete both phone clients. Their public_clients rows go with them (ON DELETE CASCADE).
DELETE FROM oauth_clients
  WHERE id IN ('run-pendant-android','run-pendant-ios') AND kind='binding' AND secret_hash IS NULL;
