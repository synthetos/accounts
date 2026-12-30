-- Test only. Apply registrations separately after the Worker changes ship.
-- Phone registrations. Never convert a confidential client on an id collision.
INSERT INTO oauth_clients(id,name,kind,redirect_uris_json) VALUES
  ('run-pendant-android','Run pendant Android','binding','["https://staging.run.synthetos.com/auth/pendant/android"]'),
  ('run-pendant-ios','Run pendant iOS','binding','["https://staging.run.synthetos.com/auth/pendant/ios"]')
ON CONFLICT(id) DO UPDATE SET name=excluded.name,redirect_uris_json=excluded.redirect_uris_json
  WHERE oauth_clients.kind='binding' AND oauth_clients.secret_hash IS NULL;

INSERT INTO public_clients(client,platform) VALUES
  ('run-pendant-android','android'),('run-pendant-ios','ios')
ON CONFLICT(client) DO UPDATE SET platform=excluded.platform;
