# Account management

`GET /account` (also `/`) renders the profile, linked identities and up to 100
active sessions across all products. The current session appears first, followed
by the other sessions in order of most recent use. It contains no script. Display values
are HTML-escaped. Session rows show product, creation/last-use time, coarse
browser/OS and country. Run sessions inherit the browser label from the Accounts
session used to sign in. Raw user agents and IP addresses are not retained.

Every account mutation form uses a synchronizer token bound to the session ID,
action (including its target ID) and expiry. POST requires a valid accounts
session, exact HTTPS Origin, same-origin Sec-Fetch-Site when present and form
content type. Missing/duplicate fields, JSON bodies and cross-action tokens fail.
Mutations recheck user ownership and active session state in their D1 transaction;
a valid CSRF token is not a substitute for authorization.

## Session controls

- `/account/sessions/revoke` signs out one owned session, including another product.
- `GET /account/sessions/confirm` explains which apps will sign out. Cancel returns to the dashboard.
- `POST /account/sessions/revoke-all` signs out every session owned by this account.

Both revocations are audited. Only the accounts cookie is cleared when the current
session is revoked; no Clear-Site-Data header is emitted. Session validation in
products must use primary-backed checks. These operations do not send commands
to a machine or cancel an accepted operation; the never-gated stop/recovery paths
remain available under the machine safety rules.

## Step-up and linking

`POST /account/step-up` starts a ten-minute flow bound to both the existing
accounts session and an independent `__Host-acct_manage_<state hash>` nonce cookie. State and
nonce are stored hashed. The PKCE verifier is AES-GCM sealed with origin,
purpose, session ID and both hashes as authenticated data. The existing registered
GitHub callback dispatches using server-stored state, not a caller-selected user
or purpose. It consumes the flow once, verifies the current session/cookie, and
uses S256 plus `prompt=select_account` for the provider round trip.

[GitHub's account picker](https://github.blog/changelog/2024-06-07-account-picker-updates-for-oauth-and-github-app-sign-in/)
selects an account; it is not a promise of a fresh password or MFA challenge.
The returned numeric subject must match an identity already linked to this user.
Success audits the verification and sets `step_up_at`. A mismatch audits the
failure, revokes the originating session, clears its cookie and never creates a
new user or identity. Revocation and expiry are checked again after the network
round trip. Cancelling does not grant verification. Step-up validity is strictly
less than ten minutes, and a new verification attempt clears the old marker.

Account form HTML uses `Referrer-Policy: same-origin` and self-only form-action.
A verification/link POST returns a script-free page with an explicit “Continue
to GitHub” hyperlink; that response has no-referrer and self-only form-action.
This avoids a form redirect chain to GitHub without relaxing the account page's
CSP. Only login form HTML permits GitHub in form-action. Chromium tests exercise
the actual account POST/link and a no-referrer negative control with external
network blocked.

After step-up, `/account/identities/link` starts a second provider flow for the
new identity. Only the GitHub adapter is available now; Google is future work.
The callback requires the same active accounts session and still-fresh step-up.
It refuses identities owned by another user and audits that refusal. There are
no silent merges and no email-based linking. GitHub email remains discarded.

`/account/identities/unlink` requires fresh step-up and refuses the last identity,
including concurrent attempts. It revokes sessions authenticated through that
identity before removing it. New sessions record `sign_in_identity_id`, which
also propagates through code exchange. Legacy sessions with unknown provenance
are conservatively revoked on any unlink. All these writes share one D1 batch.

## Export and deletion boundary

The full export ZIP/R2 pipeline, deletion grace/cancel flow, product fan-out,
retry/finalization and tombstones are **A2-08**, not implemented here. The account
page explicitly says these features are unavailable and their buttons are disabled.
`POST /account/export` and `/account/delete` nevertheless enforce the complete
session/form/step-up gate; only then do they return 501 without mutating data.
A2-08 must replace that final refusal with the complete reviewed workflow.
The existing RPC deletion admission queues product jobs; it must not be wired to
an incomplete public deletion UX. The intended security audit retention is one year.
The current account UI cannot complete deletion or remove GitHub posts.

## Invitations and roles

Both environments set `OPEN_SIGNUP=false`. The GitHub ID list bootstraps
an admin only when there is no role history. Removing access prevents a
later sign-in from bootstrapping that person again.

Admins and moderators can inspect people and role history at `/admin/people`.
Open **People & access** from the account page. Search by part of a GitHub
username (case-insensitive, optional leading `@`) or by exact GitHub ID.
Use **Current role** to narrow the list. **No access** shows people without a role.

The server returns up to 25 people per page. **Previous** and **Next** keep
the search and role filter. **Clear** resets both. **Role history** shows
the latest 100 changes matching the search, regardless of role or page.
On narrow screens, session and People rows stack with labels.

Only admins can invite by GitHub login, change a role or remove access.
Give a reason for each change. Use the existing row for someone who already
has access. If the row changed, refresh and review it before trying again.
The last admin cannot be removed or demoted. A successful change returns
to the unfiltered first page. Search again to check the new role.

Members have no serial capability. Testers, moderators and admins have
`run.connect`. See [Run binding](RP_CONTRACT.md#run-binding) for session
checks and the [production checklist](production-provisioning.md) for setup.

## Browser recovery

| What happened | Next step |
| --- | --- |
| GitHub sign-in was cancelled (400) | Use **Try again**. If the link expired, restart from the original app. |
| Invitation required (403) | Use the invited GitHub account. If you started in Run, try again there. |
| Invalid People search (400) | Return to People. Check the role and page. Use up to 39 letters, digits or hyphens after any leading `@`. |
| Expired form (403) | Open a fresh form from the recovery link. Check the current values before submitting. |
| Stale or repeated role change (409) | Follow **Back to People** and check the current row. The stale submission did not change it. |
| Session ended during an account change (401) | Sign in again. For a People change, lost access returns 403. Check the active account and role. |
| Unknown page (404) | Check the address or follow **Your account**. |

The [browser error tests](../workers/accounts/test/browser-errors.test.mjs)
check recovery links and status codes. API clients should use protocol responses
as described in the [relying-party contract](RP_CONTRACT.md).

## Operational limits

Scheduled audit cleanup and transactional security emails are outstanding.
Do not rely on email alerts for new devices, identity changes or sign-out.
