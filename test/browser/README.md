# Login navigation regression

This checks the actual compiled Worker and local D1 using Python Playwright and
real headless Chromium. All browser requests, including redirected requests, are
intercepted through CDP; a closed loopback proxy prevents any missed request from
reaching the Internet. The GitHub authorization page is a static stub, and no
GitHub credentials are used. No production origin, database or secret is involved.

Use the pinned Node and pnpm versions. Install the workspace dependencies
and both CI toolchains from the repository root before running locally.

```sh
corepack pnpm install --frozen-lockfile --ignore-scripts
corepack pnpm --dir ci/build-toolchain install --frozen-lockfile --ignore-scripts
corepack pnpm --dir ci/deploy-toolchain install --frozen-lockfile --ignore-scripts
```

Python dependencies are wheel-only, pinned and hash checked for the CI Linux
Python 3.12 and local macOS ARM Python 3.9 environments:

```sh
python3 -m venv .browser-venv
.browser-venv/bin/python -m pip install --require-hashes --only-binary=:all: -r test/browser/requirements.txt
.browser-venv/bin/python test/browser/licences.py | node test/browser/check-licences.mjs
.browser-venv/bin/python -m playwright install chromium
.browser-venv/bin/python test/browser/run.py
```

The runner starts and disposes its local Worker. It refuses an occupied port and
accepts `--port` or `--executable /path/to/chromium` for local troubleshooting.
`BROWSER_ARTIFACT_DIR=/absolute/path/to/artifact` tests that artifact's modules and
migrations without rebuilding. Without that variable, the fixture builds locally.
The CI `browser` job downloads the build artifact, installs the pinned browser,
and runs these controls without secrets. Attestation and deployment depend on it.
Hosted CI has not been run; local execution does not imply a hosted result.

The three checks distinguish browser behavior from server-side status assertions:

- Actual login HTML: the form sends the exact Origin, receives a 303, and reaches
  the intercepted GitHub authorize URL with no CSP violation or Referer header.
- Change only its form CSP back to `form-action 'self'`: the POST still receives
  a 303, but Chromium blocks the redirect and reports a form-action violation.
- Change only its Referrer-Policy back to `no-referrer`: Chromium sends
  `Origin: null` and the unchanged exact-Origin check refuses the POST with 403.

The test fails if any interception handler fails. The CI browser job uses this same harness.

The harness also checks account forms: actual same-origin POST followed by an
explicit GitHub hyperlink succeeds with self-only form-action; changing the form
document to no-referrer produces Origin:null and a 403. The signed-in browser
fixture is synthetic and belongs only to the loopback test server.

The four Python packages have their installed licence metadata checked through
the same repository policy as npm dependencies. The pinned greenlet and
typing_extensions packages have explicit dev-only Python licence exceptions;
their notices remain in the installed wheels. None enters the Worker artifact.

## People page

`people-server.mjs` serves the real account routes with an in-memory SQLite identity
database and synthetic GitHub lookups on loopback only. `people.py` uses Chromium
CDP interception and a closed proxy, exercises add/search/remove/audit and
moderator read-only access, and saves light/dark screenshots. It needs the same
Python Playwright environment as the login test. Start the server from the repo
root, then run:

```sh
.browser-venv/bin/python test/browser/people.py --port 18985 --screens /absolute/path/to/screens
```

Start the server with `node test/browser/people-server.mjs`; stop it after the test.
Use `--executable` to select an installed Chromium. This fixture checks browser
behavior against the source routes; `test/local-worker.test.mjs` separately checks
the compiled Worker and its RPC binding in workerd/D1.
