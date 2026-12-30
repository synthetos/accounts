# Identity migrations

`0009` adds public client registrations and session rotation fields. It registers
no clients. To retire this feature, first revoke public sessions in a forward
migration, then delete those sessions and registrations. Leave existing clients,
session columns and counters intact.

The phone clients are registered by `clients/staging.sql` (staging only for now).
**Worker rollback order.** A Worker older than AC2 would treat a phone client as an
ordinary binding client. Before rolling the Worker back to such a version:

1. Run `docs/ops/pendant-rollback.sql` on that environment's database with
   `wrangler d1 execute --file`. It removes the callbacks, revokes and records the phone
   sessions, deletes their sessions, codes and any deletion job, then deletes both
   phone clients, whose `public_clients` rows go with them. Run it again if its last
   statement fails because a phone signed in meanwhile.
2. Check that `SELECT count(*) FROM oauth_clients WHERE id LIKE 'run-pendant-%'` is 0.
3. Remove the phone statements from `clients/<environment>.sql` in the same change,
   or the next deploy registers them again.
4. Only then roll the Worker back.

The deploy job's automatic rollback after a failed public check goes back one
version only. It needs no cleanup while that version already includes AC2.

Apply the numbered SQL files through Wrangler's migration ledger, in order.
`0001` creates the eight RUN_PLAN §4.1 tables; `0002` adds indexes without
changing existing data or application queries. `0003` replaces only the audit
delete guard and adds retention indexes; existing records are preserved.

Local D1 validation (no Cloudflare credentials or deployed database needed):

```sh
corepack pnpm --dir ci/deploy-toolchain install --frozen-lockfile --ignore-scripts
corepack pnpm test:d1
```

`wrangler.local.json` has an intentionally synthetic database id, and the test
passes `--local` on every call with a temporary persistence directory. The
fixture is test-only and must never be included in production migrations.

Timestamp fields are integer Unix seconds. Token/code/state hashes use lowercase
SHA-256 hex. PKCE challenge and encrypted verifier fields are distinct. Session
and code validation, exact redirect URI checks, JSON-array entry validation,
PKCE verification, encryption of verifiers and provider-specific TTL policies
belong to A1-03/A1-04; constraints alone do not authenticate anyone.

Authorization codes and requests must be consumed with a conditional UPDATE
that checks unused state and expiry atomically; the tests demonstrate the shape,
including browser nonce binding. Do not use a read-then-write sequence.

Audit rows deliberately have no cascading user/session foreign keys. They
remain after account deletion with a pseudonymous `usr_<ULID>` reference.
The launch privacy text must disclose that security audit records survive account
deletion until their retention period expires; this is not anonymous data.
UPDATE is always blocked. DELETE is allowed only for rows older than 365 days,
using the database clock; the exact 365-day boundary remains protected.
The required bounded retention job is future work: prune with `at < now - 31536000`
using `security_audit_by_time`. No request handler may disable the guards.
There is currently no application mutation or pruning path, so this migration
enables the policy but does not schedule automatic deletion.

Account finalization must confirm every product deletion, remove completed
deletion-job rows, then remove the user. The restrictive FK intentionally prevents
deletion while any job remains, including completed jobs awaiting cleanup.
The finalizer must enforce completion; the FK alone does not check job status.

Session retention is 30 days after effective expiry. Since idle expiry is always
at or before absolute expiry, the pruning query can use `idle_expires_at < cutoff`
with `sessions_by_idle_expiry`; `sessions_by_expiry` remains for absolute expiry.
Retention jobs and their scheduling are not implemented by A1-02.

`0005` adds a nullable RP OIDC `nonce` column for authorization-code exchange. Preserve and echo the RP's
nonce exactly; a stored hash alone cannot supply that claim. This is distinct
from the pre-auth browser cookie binding in `auth_requests.browser_nonce_hash`.
A1-03 requests no email scope, discards email returned in GitHub's profile, and
tests that sign-in leaves `identities.email IS NULL` and `email_verified = 0`.
`0004` adds sign-in request timestamps, atomic rate-limit counters, seven-day
webhook delivery records and provider revocation timestamps. Accounts client
registration is inserted idempotently. Revocation metadata prevents a callback
started before revocation from minting a session; delivery-ID inserts and session
revocation share one D1 batch. Distinct revocation events may have identical
payloads, so only delivery IDs are unique, not payload hashes.

Future schema changes use expand/contract: add nullable columns or compatible
tables first; deploy readers/writers; backfill with a reviewed job; remove old
fields only after the compatibility window and a separate review. Never edit a
numbered migration after it has been applied. Use a new forward migration.

Guard replacement is a narrow exception to strictly additive (expand-only)
changes: a guard may be relaxed only to implement a published retention rule,
with independent review and boundary tests. Keep the DROP and replacement CREATE
in one migration file, as in `0003`; never split them across migrations or run
them manually as separate commands. Apply through `wrangler d1 migrations apply`,
whose per-migration atomicity keeps the guard replacement together. On failure,
the entire migration rolls back, so the old guard remains rather than leaving
an unguarded database. See [Cloudflare's migration rollback contract](https://developers.cloudflare.com/d1/wrangler-commands/#d1-migrations-apply).

Production D1 resources, environment bindings, migration application and
deployment remain part of A1-07. No resources have been created by this task.

`0005` also adds the origin session FK, unique redemption marker, step-up columns
and encrypted browser-bound authorization continuations. Legacy codes without an
origin session cannot be exchanged. The step-up marker has no ordinary-login writer;
A1-05 sets it only after a fresh same-subject provider round trip.

`0006` adds browser/session-bound management requests and sign-in identity provenance.
Identity unlink revokes matching sessions before deleting the identity; legacy
sessions with null provenance are revoked conservatively. The FK uses SET NULL
so revoked session records survive unlink for their retention period. Management
requests expire after ten minutes and are pruned in bounded batches on creation.

`0007` adds the introspection counter: one row per registered confidential client,
shared across Worker isolates. Requests beyond 600 per fixed 60-second window are
refused. Counters saturate at 601, reset on the next request after the window, and
cascade when a client is removed. No bearer tokens are persisted in this table.
