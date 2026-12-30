-- Existing clients and sessions retain their original fields and constraints.
CREATE TABLE public_clients (
  client TEXT PRIMARY KEY NOT NULL REFERENCES oauth_clients(id) ON DELETE CASCADE,
  platform TEXT NOT NULL CHECK (platform IN ('android','ios'))
) STRICT;

CREATE TRIGGER public_clients_insert BEFORE INSERT ON public_clients
WHEN NOT EXISTS (
  SELECT 1 FROM oauth_clients WHERE id=NEW.client
    AND kind='binding' AND secret_hash IS NULL
    AND id NOT IN ('run','accounts')
)
BEGIN SELECT RAISE(ABORT, 'ineligible public client'); END;

CREATE TRIGGER public_clients_update BEFORE UPDATE ON public_clients
WHEN NOT EXISTS (
  SELECT 1 FROM oauth_clients WHERE id=NEW.client
    AND kind='binding' AND secret_hash IS NULL
    AND id NOT IN ('run','accounts')
)
BEGIN SELECT RAISE(ABORT, 'ineligible public client'); END;

CREATE TRIGGER public_client_binding BEFORE UPDATE ON oauth_clients
WHEN EXISTS (SELECT 1 FROM public_clients WHERE client=OLD.id)
  AND (NEW.kind<>'binding' OR NEW.secret_hash IS NOT NULL OR NEW.id IN ('run','accounts') OR NEW.id IS NOT OLD.id)
BEGIN SELECT RAISE(ABORT, 'ineligible public client'); END;

CREATE TRIGGER public_client_parent_insert BEFORE INSERT ON oauth_clients
WHEN EXISTS (SELECT 1 FROM public_clients WHERE client=NEW.id)
  AND (NEW.kind<>'binding' OR NEW.secret_hash IS NOT NULL OR NEW.id IN ('run','accounts'))
BEGIN SELECT RAISE(ABORT, 'ineligible public client'); END;

ALTER TABLE sessions ADD COLUMN prev_token_hash TEXT
  CHECK (length(prev_token_hash)=64 AND prev_token_hash NOT GLOB '*[^0-9a-f]*');
ALTER TABLE sessions ADD COLUMN rotated_at INTEGER CHECK (rotated_at>=created_at);
ALTER TABLE sessions ADD COLUMN successor_used INTEGER NOT NULL DEFAULT 0 CHECK (successor_used IN (0,1));
CREATE INDEX sessions_by_previous_token ON sessions(prev_token_hash) WHERE prev_token_hash IS NOT NULL;

CREATE TABLE refresh_retired (
  token_hash TEXT PRIMARY KEY NOT NULL CHECK (length(token_hash)=64 AND token_hash NOT GLOB '*[^0-9a-f]*'),
  session_id TEXT NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
  retired_at INTEGER NOT NULL CHECK (retired_at>=0)
) STRICT;
CREATE INDEX refresh_retired_by_session ON refresh_retired(session_id);
