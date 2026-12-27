# Synthetos Accounts

The single sign-in for Synthetos products. It runs at **accounts.synthetos.com**
(staging: staging.accounts.synthetos.com) as one Cloudflare Worker with a D1
database. Run (run.synthetos.com) signs people in through it, and the forum and
future products will too.

People sign in with GitHub. Accounts are **invite-only**: an admin grants a role
before someone can sign in.

## What it does

- **GitHub sign-in.** A GitHub App user-authorization flow with state and PKCE.
  It asks for no GitHub permissions and keeps only the account id, login, name
  and avatar URL. Email is discarded. GitHub tokens are never stored or logged.
- **Roles and invitations.** Four roles: `member`, `tester`, `moderator` and
  `admin`. Testers and above may connect Run to a machine (`run.connect`).
  Admins and moderators can [search People](docs/ACCOUNT_MANAGEMENT.md#invitations-and-roles)
  and filter by role. Only admins can change access. Each change writes an audit
  row in the same transaction. The last admin must keep access.
- **Account page.** `/account` lists active sessions across products, with the
  current one first. People can sign out one session, or every session after a
  confirmation page. Linked identities and account data are in collapsed sections.
- **Single sign-on for products.** An authorization-code flow (PKCE S256, exact
  redirect match, single-use 60-second codes) plus ES256 ID tokens and a JWKS
  endpoint. Run talks to Accounts over a Cloudflare service binding (RPC);
  confidential HTTPS clients use `/token` and `/introspect`. See the
  [relying-party contract](docs/RP_CONTRACT.md).
- **GitHub revocation webhook.** `POST /webhooks/github` verifies the signature,
  de-duplicates deliveries and revokes sessions when someone revokes the app.

Pages are server-rendered and script-free. Search uses GET. Forms that change
account data use POST with an action token and an exact Origin check.
See [browser recovery](docs/ACCOUNT_MANAGEMENT.md#browser-recovery) for expired
forms, cancelled sign-ins and stale role changes.

## Sessions

| Session | Idle | Absolute |
|---|---|---|
| Accounts (this site) | 14 days | 30 days |
| Run, normal computer | 12 hours | 7 days |
| Run, shared computer | 1 hour | 7 days (browser-session cookie) |

D1 stores only token hashes. Cookies are host-only, Secure and HttpOnly.

## Repository layout

| Path | What it holds |
|---|---|
| `workers/accounts` | The Worker: sign-in, account pages, people admin, OIDC, RPC, webhook |
| `packages/auth-core` | Tokens, cookies, request guards and ES256 JWTs (WebCrypto, no dependencies) |
| `packages/idp` | The identity-provider interface and the GitHub adapter |
| `migrations` | D1 schema migrations, applied in order by CI |
| `clients` | Relying-party registrations per environment (Run's exact callback) |
| `tools` | Build, deploy preflight, secret provisioning, backups and policy checks |
| `test` | Local D1/workerd tests and the real-Chromium browser checks |
| `ci` | Separately pinned build (TypeScript and esbuild) and deploy (Wrangler only) toolchains |
| `docs` | Contracts and operations runbooks (below) |

## Develop and test

Use Node 22.18 or newer and the pnpm version pinned in `package.json`.

```sh
corepack pnpm install --frozen-lockfile --ignore-scripts
corepack pnpm test         # unit, policy and type-contract tests (network blocked)
corepack pnpm typecheck
corepack pnpm lint
corepack pnpm --dir ci/build-toolchain install --frozen-lockfile --ignore-scripts
corepack pnpm check:quick  # local checks and build with incremental mutation testing
```

Lint requires a full Git checkout. It checks the effective ESLint rules for
JavaScript and TypeScript across the repository, excluding dependencies, generated
build output, Wrangler and Stryker work directories and the root `reports/` folder.
The limits are 15 for complexity, 4 parameters, 80 lines per function (including
immediately invoked functions) and 400 lines per file. Comments and blank lines count.

Run `pnpm lint --shrink` after reducing an exception in `tools/modularity/baseline.json`
and commit the smaller baseline with the change. Fix the violation before renaming
or moving its file or function. Same-name functions are numbered in source order
within their enclosing function or class. A method in another class cannot
renumber them. Lint uses the lowest allowance in first-parent history. Reverting
an accidental increase restores a passing check, but retired entries stay retired.

`pnpm test` preloads `workers/accounts/test/no-network.mjs`, so no test can reach
GitHub. Include that `--import` when running a single test file:

```sh
node --import ./workers/accounts/test/no-network.mjs --test workers/accounts/test/sign-in.test.mjs
```

The local D1 tests use the separate pinned Wrangler toolchain. The Worker
fixture runs the build. From the repository root, install the build tools above, then run both commands.

```sh
corepack pnpm --dir ci/deploy-toolchain install --frozen-lockfile --ignore-scripts
corepack pnpm test:d1
```

See [browser checks](test/browser/README.md) for the separate Chromium suite.
Full mutation testing (`pnpm mutation`) takes about two hours and runs nightly in CI.

## Configuration

Non-secret settings live in `workers/accounts/wrangler.json`, per environment:

| Setting | Meaning |
|---|---|
| `AUTH_ENABLED` | Must be `true`, or every route returns 503 |
| `ACCOUNT_ORIGIN` | The exact HTTPS origin of this environment |
| `GITHUB_APP_ID`, `GITHUB_CLIENT_ID` | The Synthetos GitHub App (5562809), shared by staging and production |
| `GITHUB_ALLOWED_IDS` | GitHub IDs eligible for initial admin access. A removed role is never seeded again. |
| `OPEN_SIGNUP` | `false`: invite-only. `true` would let anyone sign in as `member`. |
| `IDENTITY` | The D1 database binding |

Secrets are set by the protected `staging-secrets` and `production-secrets`
workflows, never by hand: `GITHUB_CLIENT_SECRET`, `GITHUB_WEBHOOK_SECRET`,
`OAUTH_STATE_KEY`, `FORM_KEY`, `RATE_KEY` and `ID_TOKEN_PRIVATE_JWK`.
The Worker checks the app and session secrets before routing requests.
ID token signing and JWKS publication also require the signing key.
Keep secret values out of this repository.

## Release

`accounts-ci` runs on every pull request and push to `main`: typecheck, lint,
dependency boundaries and licences, unit tests, D1 migrations on local workerd,
two clean builds that must match byte for byte, an artifact smoke test, e2e and
the real-Chromium browser checks. Only that attested artifact is deployed.

A push to `main` deploys staging automatically, then waits for the owner's
approval in the protected **production** environment. Each deploy runs the
preflight, applies migrations, registers relying parties, deploys, then backs up.

| Workflow | Use |
|---|---|
| `ci.yml` | Checks, build, attest, deploy staging, then production on approval |
| `mutation.yml` | Nightly full mutation run (90% floor per package) |
| `staging-secrets.yml`, `production-secrets.yml` | Set missing Worker secrets, sync the webhook secret |
| `production-provision.yml` | Create the production D1 database once |
| `database-restore.yml` | Restore D1 from Time Travel or a SQL backup |

## Documentation

- [Relying-party contract](docs/RP_CONTRACT.md): endpoints, RPC methods, tokens, client registration
- [Account management](docs/ACCOUNT_MANAGEMENT.md): account page, session controls, step-up and linking
- [CI and mutation testing](docs/ops/ci.md)
- [Database backups and restore](docs/ops/database-backups.md)
- [ID token key rotation](docs/ops/id-token-rotation.md)
- [Production provisioning](docs/production-provisioning.md)
- [Migrations](migrations/README.md)
- [Security policy](SECURITY.md)

The ordered go-live steps for Accounts and Run together are in Run's
[go-live checklist](https://github.com/synthetos/run/blob/main/docs/ops/go-live-staging.md).

## License

Apache-2.0. See [LICENSE](LICENSE).
Bundled third-party code (Hono, MIT) is listed in [THIRD_PARTY_NOTICES](THIRD_PARTY_NOTICES).
