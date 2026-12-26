# Production provisioning

Owner decision, 2026-11-13. The owner approves protected production jobs; no local wrangler or dashboard resource provisioning.

Run `production-provision` on main and approve production. It looks up `identity` with the separate D1: Edit credential, creates only when absent, and prints its non-secret id. Submit that id in a reviewed PR replacing `IDENTITY_DATABASE_ID_PLACEHOLDER`. The existing deploy-production job still requires preflight, migrations and relying-party registration before deploying its attested artifact. `GITHUB_ALLOWED_IDS` stays exactly `["231731"]`.

Create a new client secret on the existing Synthetos GitHub App and save it as `APP_CLIENT_SECRET` in this repository's protected **production** environment. Do not use staging's client secret. Do not place its contents in logs, source, issues or reviews.

Set the same random secret (at least 32 UTF-8 bytes) on the Synthetos GitHub App webhook and as `APP_WEBHOOK_SECRET` in the protected production environment. Confirm a delivery reaches the production webhook successfully after provisioning.

After the first accounts deploy, run `production-secrets` on main, choose accounts and approve production. After Run's database provisioning, configuration PR and deployment, repeat with Worker run.

For Accounts, CI maps `APP_CLIENT_SECRET` to `GITHUB_CLIENT_SECRET` and overwrites `GITHUB_WEBHOOK_SECRET` from `APP_WEBHOOK_SECRET` on every run. A missing or short webhook secret fails the job without replacing the Worker value. Other existing secrets are retained. CI reports names only.

CI generates missing Accounts keys `OAUTH_STATE_KEY`, `FORM_KEY`, `RATE_KEY` and `ID_TOKEN_PRIVATE_JWK`, and Run keys `RUN_STATE_KEY` and `RUN_RATE_KEY`. CLOUDFLARE_API_TOKEN is confined to secret-setting steps; CLOUDFLARE_D1_API_TOKEN is confined to database provisioning/migrations. CLOUDFLARE_ACCOUNT_ID is an environment variable.

Production uses the existing Synthetos GitHub App 5562809 with callback https://accounts.synthetos.com/auth/github/callback. No new app is created. See run's docs/ops/go-live-staging.md §7 for the ordered checklist and unchanged prerequisites and acceptance checks.
