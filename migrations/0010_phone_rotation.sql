-- Preserve the overwritten hash inside the same conditional UPDATE, including
-- when a lost answer is retried and prev_token_hash must remain unchanged.
CREATE TRIGGER retire_phone_hash AFTER UPDATE OF token_hash ON sessions
WHEN OLD.token_hash IS NOT NEW.token_hash
  AND EXISTS (SELECT 1 FROM public_clients WHERE client=NEW.client)
BEGIN
  INSERT INTO refresh_retired(token_hash,session_id,retired_at)
  VALUES (OLD.token_hash,NEW.id,NEW.last_seen_at);
END;
CREATE INDEX refresh_retired_by_time ON refresh_retired(retired_at);
CREATE INDEX refresh_retired_window ON refresh_retired(session_id,retired_at);
