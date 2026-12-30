# Production provisioning

Owner decision, 2026-11-13. The owner approves protected production jobs; no local wrangler or dashboard resource provisioning.

The production `IDENTITY` binding already names `identity` and its database ID in
`workers/accounts/wrangler.json`. For approved provisioning, dispatch
`production-provision` on main and approve production. It looks up the database
by name and creates it only if absent. Compare the reported ID with the
production binding. Stop on a mismatch and review the database and its data
before proposing any binding change in a PR. Provisioning does not deploy.

The production deploy runs preflight, migrations and Run client registration
before deploying the attested artifact. Keep `OPEN_SIGNUP=false` and
`GITHUB_ALLOWED_IDS` at `["231731"]`. This is the [admin bootstrap](ACCOUNT_MANAGEMENT.md#invitations-and-roles).

For initial setup, create a new client secret on the existing Synthetos GitHub App and save it as `APP_CLIENT_SECRET` in this repository's protected **production** environment. Do not use staging's client secret. Do not place its contents in logs, source, issues or reviews.

Set the same random secret (at least 32 UTF-8 bytes) on the Synthetos GitHub App webhook and as `APP_WEBHOOK_SECRET` in the protected production environment. Confirm a delivery reaches the production webhook successfully after provisioning.

After the first accounts deploy, run `production-secrets` on main, choose accounts and approve production. After Run's database provisioning, configuration PR and deployment, repeat with Worker run.

For Accounts, CI fills a missing client secret by mapping `APP_CLIENT_SECRET` to `GITHUB_CLIENT_SECRET`. It overwrites `GITHUB_WEBHOOK_SECRET` from `APP_WEBHOOK_SECRET` on every run. A missing or short webhook secret fails the job without replacing the Worker value. Other existing secrets are retained. CI reports names only.

CI generates missing Accounts keys `OAUTH_STATE_KEY`, `FORM_KEY`, `RATE_KEY` and `ID_TOKEN_PRIVATE_JWK`, and Run keys `RUN_STATE_KEY` and `RUN_RATE_KEY`. The secrets workflow uses `CLOUDFLARE_API_TOKEN`. The provisioning workflow
uses `CLOUDFLARE_D1_API_TOKEN`. Both read `CLOUDFLARE_ACCOUNT_ID` from
environment variables.

The signing Worker reads the private signing key from `ID_TOKEN_PRIVATE_JWK`.
`ID_TOKEN_NEXT_JWKS` and `ID_TOKEN_PREVIOUS_JWKS` are optional sets of public
verification keys published through `/jwks`. Leave them unset at initial
provisioning. The secrets plan generates neither set. Follow the
[rotation procedure](ops/id-token-rotation.md) when changing the signer.
Phone grants use the existing `ACCOUNT_ORIGIN` configuration and `IDENTITY`
database binding. Neither contains a phone client secret.

Production uses the existing Synthetos GitHub App 5562809 with callback https://accounts.synthetos.com/auth/github/callback. No new app is created. See run's docs/ops/go-live-staging.md §7 for the ordered checklist and unchanged prerequisites and acceptance checks.
