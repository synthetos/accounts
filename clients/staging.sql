-- The run relying party for the staging identity database (A1-07; docs/RP_CONTRACT.md "Registration").
-- Reviewed configuration, applied by the deploy-staging job after the migrations and before the Worker.
-- Exactly one exact HTTPS callback: run's own host for this environment. Idempotent.
INSERT INTO oauth_clients(id,name,kind,redirect_uris_json,secret_hash)
VALUES ('run','Synthetos Run','binding','["https://staging.run.synthetos.com/auth/callback"]',NULL)
ON CONFLICT(id) DO UPDATE SET name=excluded.name,kind=excluded.kind,
  redirect_uris_json=excluded.redirect_uris_json,secret_hash=NULL;

-- The Run pendant phone clients (docs/RP_CONTRACT.md "Native public clients"). Staging only for now.
-- The deploy may send these statements one at a time, so each boundary must be safe by itself:
-- 1. Both parents in one statement, with no callback yet. If either id belongs to anything other than
--    a binding client without a secret, nothing is inserted and statement 2 fails, which stops the deploy.
--    A rerun keeps the existing callbacks, so signed-in phones keep working during a deploy.
-- 2. Both public_clients rows. This fails unless both parents are eligible binding rows.
-- 3. One exact callback each, only on rows that are public clients. Until here no phone can sign in.
-- Undo before any Worker rollback to a version without public clients: docs/ops/pendant-rollback.sql.
INSERT INTO oauth_clients(id,name,kind,redirect_uris_json,secret_hash)
SELECT column1,column2,'binding','[]',NULL FROM (VALUES
  ('run-pendant-android','Run pendant Android'),
  ('run-pendant-ios','Run pendant iOS'))
WHERE NOT EXISTS (SELECT 1 FROM oauth_clients WHERE id IN ('run-pendant-android','run-pendant-ios')
  AND NOT (kind='binding' AND secret_hash IS NULL))
ON CONFLICT(id) DO UPDATE SET name=excluded.name
  WHERE oauth_clients.kind='binding' AND oauth_clients.secret_hash IS NULL;

INSERT INTO public_clients(client,platform) VALUES
  ('run-pendant-android','android'),
  ('run-pendant-ios','ios')
ON CONFLICT(client) DO UPDATE SET platform=excluded.platform;

UPDATE oauth_clients SET redirect_uris_json=CASE id
    WHEN 'run-pendant-android' THEN '["https://staging.run.synthetos.com/auth/pendant/android"]'
    WHEN 'run-pendant-ios' THEN '["https://staging.run.synthetos.com/auth/pendant/ios"]' END
  WHERE id IN ('run-pendant-android','run-pendant-ios') AND kind='binding' AND secret_hash IS NULL
    AND id IN (SELECT client FROM public_clients);
