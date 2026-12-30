# Relying-party contract

This is a restricted first-party authorization-code profile, following
[OIDC Core's code flow](https://openid.net/specs/openid-connect-core-1_0.html#CodeFlowAuth)
and [PKCE S256](https://www.rfc-editor.org/rfc/rfc7636#section-4).
It supports `response_type=code`, query responses, S256, ES256 and single string
audiences. Browser clients use only `scope=openid`. Only the two native pendant
clients use an additional scope and refresh tokens. Implicit and hybrid flows,
dynamic registration, request objects and prompt modes other than `none` are
refused. There is no UserInfo endpoint.

## Registration and browser handoff

Register each client in `oauth_clients` through reviewed configuration (Run is registered by
`clients/staging.sql` and `clients/production.sql`, applied by the matching deploy job, each with only its
own environment's callback). Redirects
must be exact HTTPS strings with no credentials or fragments; no prefix, wildcard,
normalization or subdomain matching. `run` is a binding client with exactly one
registered callback. Confidential clients have a SHA-256 secret hash; provision
an independent random 256-bit secret, never a GitHub secret. No production clients
or secrets are provisioned by these migrations.

The browser RP starts a flow with independent random state, an OIDC nonce and an S256
verifier. Store the verifier, exact redirect, validated local return path and
SHA-256 of the RP's random pre-auth cookie nonce server-side. The pre-auth cookie
must be host-only, Secure, HttpOnly and Lax, with a ten-minute expiry. Consume that
flow once on callback and verify its browser nonce **before exchanging a code**.
A code/verifier alone does not establish that the callback belongs to this browser.

Send `/authorize` these parameters: `client_id`, `redirect_uri`, `response_type=code`,
`scope=openid`, `state`, `nonce`, `code_challenge`, `code_challenge_method=S256`.
State and optional nonce are nonempty, at most 1024 characters and contain no
whitespace/control characters. All parameters are single-valued. Unknown parameters
are refused. `prompt=none` returns `login_required` to the verified redirect when
there is no active accounts session. Other malformed requests fail locally without
redirecting to caller-controlled destinations.

When sign-in is needed, accounts saves an AES-GCM encrypted continuation, bound to
an independent `__Host-acct_authorize_<resume hash>` nonce cookie. Its random `/authorize/resume/`
path fits the existing local-only login return-path rule. It expires in ten minutes,
is consumed once, and revalidates client registration before issuing a code.
No RP state or nonce is stored in plaintext in that continuation. Continuation
creation is rate-limited; each creation prunes at most 100 expired continuations.

Codes are random 256-bit values, stored only as SHA-256 hashes, valid for sixty
seconds. They bind the user, client, exact redirect, S256 challenge, nonce and
originating accounts session. Exchange rechecks that session and the user's active
status, as well as current client registration. One D1 batch consumes the code,
creates the client session and inserts its audit entry. A unique per-attempt
redemption marker prevents two exchanges in the same second from both succeeding.
A failed batch rolls back all three writes. Code issuance also inserts an
`authorization.code_issued` audit row in the same transaction, recording client,
origin session, user and original `auth_at`, without code, nonce or state.
First-party SSO is silent; there is no additional consent page.

## Run binding

Bind the accounts Worker with `entrypoint: "RunEntrypoint"`.
[Named WorkerEntrypoints](https://developers.cloudflare.com/workers/runtime-apis/bindings/service-bindings/rpc/)
fix the client in code; the default export has no RPC methods. A missing entrypoint
refuses configuration rather than falling back. Dedicated-account isolation remains
required: possession of this binding is a privileged capability, not proof of a
particular caller Worker identity.

`exchangeCode(code, verifier, {redirectUri, deviceRecordId, sharedComputer?})`
returns `{sessionToken, idToken, expiresIn, session}`. Context comes from the trusted
run Worker, never an unchecked browser object. Run creates a provisional
device row before exchange. It must bind that row to `session.sub` before
issuing `__Host-run_sid`. If binding fails, Run refuses sign-in and must
revoke the new session. Revocation and device cleanup are best effort.
See `workers/run/src/authCallback.ts` and `workers/run/test/auth.test.ts`
in the Run repository. Separate D1 databases prevent a foreign key
between the device and identity records.

The contract specifies a host-only, Secure, HttpOnly cookie with Path=/
and SameSite=Lax (owner decision, 2026-12-28). Run sets it on
`__Host-run_sid` (`workers/run/src/authCookies.ts`). Lax lets the
browser send the session cookie on top-level GET navigations, including
a sign-in return that passed through GitHub and links from other sites.
Under Strict those arrivals would look signed out until a reload. Lax
still sends no cookie on cross-site form posts or background requests.
Normal Run sessions have 12-hour idle and 7-day absolute limits. Shared-computer sessions have
one-hour idle and the same absolute limit; run must omit cookie Max-Age for them.
Do not extend the cookie beyond the returned absolute expiry.

Every user-affecting RPC accepts a session token and derives the user from it:

- `validateSession(token)` returns the session view or null. It reads the primary
  on every invocation; active user, client, revocation, idle and absolute expiry
  are checked. Idle timestamps are updated at most once per five minutes and
  capped at absolute expiry. Do not cache this result across API requests.
- `revokeSession(token)` revokes that session only.
- `revokeAll(token)` revokes this user's **run** sessions only. Global account
  management belongs to the [account page](ACCOUNT_MANAGEMENT.md).
- `listSessions(token)` lists up to 100 newest active run sessions for that user,
  with session IDs and coarse metadata, never bearer hashes or tokens.
- `requestDeletion(token)` requires a server-written `step_up_at` strictly within
  ten minutes and not in the future. Ordinary recent sign-in is insufficient.
  It atomically marks the user deleting, revokes all clients' sessions, queues all
  registered products and audits the request. Accounts supplies the same-subject
  step-up writer and management UI. An RP session gets this marker only from a
  new code exchange after verification; ordinary sign-in does not set it. Product fan-out/retries/finalization are still future work.

All methods enforce `client=run` except `signingKeys()` and `pendantSessionActive(sid)`,
described below. Neither exception accepts a session token. A forum or accounts
token cannot be substituted for a Run token.
The RP must enforce its own CSRF, Origin and browser authorization checks before
invoking RPC mutations. RPC errors contain only static refusal codes, never D1
statements, token bindings or upstream errors. No method accepts a raw user ID or
caller-selected client.

## Confidential HTTPS clients

`POST /token` requires `client_secret_basic`, `application/x-www-form-urlencoded`
and no browser Origin. Encode each Basic credential component as form-url-encoded
before joining with a colon. The body contains exactly `grant_type=authorization_code`,
`code`, `code_verifier` and the registered `redirect_uri`. Cookies are not used for
client authentication. The run binding client cannot use this public endpoint.
The response contains `access_token` (opaque client session), `token_type=Bearer`,
`expires_in`, `id_token` and `scope=openid`. Current confidential session defaults
are 12-hour idle / 7-day absolute.

Token responses include `Pragma: no-cache`. Failed client authentication
returns 401 `invalid_client`. For an authenticated client, a missing required
field returns 400 `invalid_request`, an unsupported grant returns
`unsupported_grant_type` and an expired or consumed code returns `invalid_grant`.

`POST /introspect` implements the restricted [RFC 7662](https://www.rfc-editor.org/rfc/rfc7662)
backchannel with the same Basic authentication, form media type and no-Origin rule.
Send `token=<opaque access_token>` and optionally `token_type_hint=access_token`;
unknown hints are ignored. Unknown/duplicate parameters are refused. Authentication
runs before token lookup; invalid client credentials return 401 `invalid_client`.
Cookie-only and browser callers cannot use this endpoint, and it has no CORS.
Cookies never authenticate a call; a cookie accompanying valid Basic credentials
is ignored. Each authenticated client gets 600 attempts per fixed 60-second window,
shared in primary D1 across isolates. Invalid credentials do not consume another
client's quota. Excess calls return 429 `rate_limited`, `Retry-After: 60`, and no-store.
The counter saturates at 601 and one row per registered client bounds storage;
removing the client cascades its counter. Size/parameter failures also consume quota.

Every call validates the opaque session against primary D1, scoped to the authenticated
client. Revoked, expired, malformed, foreign-client or locked/deleting-user sessions
return exactly `{"active":false}`. Canonical, unknown, foreign and malformed tokens
take the same parameterized primary UPDATE + SELECT path; malformed tokens use a
domain-separated dummy hash and can never return active:true. This avoids an
early-return token lookup shortcut; it does not promise constant database/network latency.
Active responses contain only `active`, `client_id`, `sub`, `iat`, `exp`, `auth_time`,
`sid` and `identities`. Each identity contains only `provider`, provider subject `id`
and display-only `login`, matching the ID token. No identity row id, IP hash, country,
other session or credential is disclosed. `iat` is session issuance time;
`auth_time` is the original authentication time, as in the ID token. `exp` is the earlier
idle/absolute expiry. Validation renews idle expiry at most every five minutes,
without extending absolute expiry. All responses are no-store.

Forumbot must use its configured trusted HTTPS accounts endpoint with redirects refused, require
`active === true` and its expected `client_id`, and fail closed when a fresh check
fails. It may cache only active:true results in its own application state, keyed
by both client and token hash, for at most 60 seconds from the introspection
request's start and never past `exp`. No negative or error result may be cached.
The HTTP response remains no-store; this narrowly scoped application cache is
explicitly authorized by the RP contract, not by intermediary caching headers.
Every request must re-introspect once that cache expires; in particular a post or
edit must not proceed using an expired entry. Timeouts, outages and 429 responses
never extend a cache deadline or permit stale-while-revalidate. An ID token alone
is not a live revocation check. Revocation can therefore remain cached for up to
one minute; an already accepted operation is not cancelled retroactively.

Follow-up under RUN_PLAN §3.6: signed HTTPS logout and deletion notices to RPs
will invalidate their application caches immediately. Notices need signature,
replay, retry and delivery-failure tests; they are not implemented here.
Introspection remains the reliable fallback when a notice is lost. Forumbot's
cache and write-path integration tests belong to that RP and remain outstanding.

## Native public clients (Run pendant)

`run-pendant-android` and `run-pendant-ios` each require a `binding` row in
`oauth_clients`, a `public_clients` row and one exact HTTPS callback per environment.
`clients/staging.sql` registers them for staging; `clients/production.sql` registers
none yet. The file is safe statement by statement: both parents are inserted together
without a callback, or not at all if either id is already another kind of client; then
both `public_clients` rows; then the callbacks. Before rolling the Worker back to a
version without public clients, run `docs/ops/pendant-rollback.sql` on that database
first (see `migrations/README.md`).
They have no secret or RPC access. They open the system browser for `/authorize`
with `scope=openid run.pendant`, a required nonce and S256. Other clients keep
`scope=openid` and cannot request `run.pendant`. The discovery document remains
byte-for-byte unchanged and deliberately omits `refresh_token`, `run.pendant` and `none`.

An `Authorization` header selects confidential processing on `POST /token`, which
refuses public clients. `POST /revoke` refuses any such header. Without the header,
both endpoints accept only public clients and reject requests with `Origin`.
Other client IDs receive 401 `invalid_client` before code or session lookup.
Public clients cannot use `/introspect`.

A code grant sends exactly `grant_type=authorization_code`, `client_id`, `code`,
`code_verifier` and `redirect_uri` as form fields. It receives `access_token`,
`token_type=Bearer`, `expires_in=300`, `refresh_token`, `id_token` (60 seconds,
with the nonce) and `scope=openid run.pendant`. A renewal sends exactly
`grant_type=refresh_token`, `client_id` and `refresh_token` and receives the same
fields except `id_token`. Both grants require an active user with `run.connect`.
Loss of eligibility returns `invalid_grant`. Rate limits return 429 and revoke nothing.

Replaying a used phone code with the same client ID, redirect URI and PKCE
verifier returns `invalid_grant`. Accounts revokes the original session and
records the event. A mismatch leaves the session untouched.

Access tokens are ES256 JWTs with `typ=at+jwt` and exactly the claims `iss`, `aud`,
`sub`, `client_id`, `scope=run.pendant`, `sid`, `jti`, `iat` and `exp = iat + 300`
in integer seconds. They use the ID-token key set. Publish the next key through
`ID_TOKEN_NEXT_JWKS` at least 3 hours before it signs. Keep a retired key
published for at least 10 minutes.

The refresh token is the session bearer. Each renewal rotates it in one conditional
update. For 60 seconds after retirement, a token can be reused if no later token
has been used. Each retry retires the newest unused token. Other reuse of a known
retired token revokes the session (`refresh_reuse`). Retired hashes are kept for
7 days and pruned 100 at a time on rotation. Each session allows 10 renewals per
10 minutes. Only a current token can receive 429 from this session limit.
Grace uses count toward the limit and remain available throughout the original
grace window. Reuse outside grace revokes even at the limit. The app serializes
renewal across sockets, isolates and processes and retries a lost answer once
with the same token. Code exchange sets the idle and absolute limits. Renewal never moves
the absolute limit. An account holds at most 8 live public sessions. A ninth
sign-in evicts the least recently used in the same batch. Failed public requests
count against a per-address limit.

`POST /revoke` takes `client_id`, `token` and an optional `token_type_hint`. It
revokes a matching session for that client and answers 200 whether or not it matched.

`RunEntrypoint.signingKeys()` returns the published public keys.
`pendantSessionActive(sid)` returns `active` for a live, expired or evicted public
session whose user is active and holds `run.connect` until revocation or 12 hours
after absolute expiry, whichever comes first. The account page keeps these phones
eligible for its list of the 100 most recent sessions for the same period so the
user can sign out a phone while its relay link may still be live. This window
does not extend renewal eligibility.
Signing out everywhere covers all sessions, including those outside the list.
The check returns `revoked` in
all other cases, including an unknown session ID. It never writes.

## Identity and signing

Key users by `sub` (`usr_<ULID>`); key provider identities by `(provider, id)`.
`identities[].login` is display-only and can change. Never merge by login or email.
ID tokens contain `iss`, string `aud`, `sub`, `iat`, `exp`, `auth_time`, `identities`
and the exact nonce if supplied. They expire after 60 seconds, independent of the
opaque session lifetime. Validate signature, trusted issuer/key source, expected
audience/nonce, lifetime and timestamps. Auth-core requires an explicit clock
allowance (0..60 seconds for iat/nbf only); expiry remains strict.

`ID_TOKEN_PRIVATE_JWK` is the secret P-256 private JWK. The `kid` is derived
automatically as the base64url SHA-256 [RFC 7638 thumbprint](https://datatracker.ietf.org/doc/html/rfc7638)
of the required public members in canonical order (`crv`, `kty`, `x`, `y`).
There is no separately configured ID_TOKEN_KID; changing public key material
changes its identifier. Optional JWK metadata does not affect it.
`ID_TOKEN_NEXT_JWKS` holds a JSON array of at most one upcoming public EC key.
`ID_TOKEN_PREVIOUS_JWKS` holds up to four retired public EC keys in a JSON array.
An empty string or an unset variable means no keys in that slot. Publish NEXT
at least 3 hours before switching. Only the current private key signs.
Verifiers accept current, previous and next alike.
Run refreshes the staging pendant cache hourly. Emergency removal can take up
to an hour to reach Run, longer if a refresh fails. There is no manual refresh.
Deploy fills only an empty cache. Unknown key ids can trigger one background
refresh per minute. Production refresh starts with production pendant enablement.
Every published key must have a distinct thumbprint across all three slots.
An optional supplied `kid` must match the
derived thumbprint; private keys and duplicate thumbprints are refused. `/jwks` publishes only public allowlisted coordinates and
metadata, never `d` or caller-supplied key URLs. Signing configuration is checked
before consuming a code. Rotate by publishing the new public key ahead of issuer
switch-over and retaining previous public keys for at least ten minutes after
the switch (longer than token lifetime, clock allowance and RP cache lifetime).
RPs may refresh only this fixed trusted issuer's JWKS on an unknown kid; no
unverified JWT URL is ever fetched. Responses use no-store and no CORS.

## Production sign-in app and deployment configuration

The owner registered this zero-permission public GitHub App for accounts
(non-secret values, recorded 2026-11-01):

| Setting | Value |
|---|---|
| Name / slug | `Synthetos` / `synthetos` |
| `GITHUB_APP_ID` | `5562809` |
| `GITHUB_CLIENT_ID` | `Iv23liIlkNxE7f3oEyX4` |
| `ACCOUNT_ORIGIN` | `https://accounts.synthetos.com` |
| GitHub callback | `https://accounts.synthetos.com/auth/github/callback` |
| GitHub webhook | `https://accounts.synthetos.com/webhooks/github` |
| Webhook event | `github_app_authorization` (revocations) |

These identify the GitHub-to-accounts sign-in app, not a relying party's
`oauth_clients` registration or client secret. The accounts guard accepts this
app ID and refuses the forum app `5559540`. The owner retains the client secret,
webhook secret and PKCS#8 app private key outside repositories; the current
user-authorization adapter does not require that private key.

Staging and production use the same GitHub App with separate callbacks.
Use the protected client secret for each environment. The production
webhook secret must match the app. See [production provisioning](production-provisioning.md).

Both hosts and D1 bindings are configured in `workers/accounts/wrangler.json`.
Check the deployed routes, client registration, [roles](ACCOUNT_MANAGEMENT.md#invitations-and-roles),
sign-in and revocation in each environment. A configured host alone cannot
confirm those checks.

## Integration limits

Accounts supports confidential-client introspection. Signed notices and
product deletion delivery remain outstanding. Verify each consumer's cache
and write behavior separately. Run must keep identity checks outside the
machine, protocol and safety paths. Stop must remain available.
