// A1-07 release configuration: the deploy preflight, the per-environment run relying-party registration,
// and the deploy jobs that run them before any migration or deploy.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync } from 'node:fs';
import { DatabaseSync } from 'node:sqlite';
import { DATABASE_NAMES, HOSTS, preflightFindings } from '../deploy-preflight.mjs';

const committed = () => JSON.parse(readFileSync('workers/accounts/wrangler.json', 'utf8'));
const STAGING_DB = '66666666-7777-4888-9999-aaaaaaaaaaaa';
const PRODUCTION_DB = '11111111-2222-4333-8444-555555555555';

function filled() {
  const config = committed();
  config.d1_databases[0].database_id = PRODUCTION_DB;
  config.env.staging.d1_databases[0].database_id = STAGING_DB;
  config.env.staging.vars.GITHUB_APP_ID = '7000001';
  config.env.staging.vars.GITHUB_CLIENT_ID = 'Iv23liSTAGINGclient1';
  return config;
}

test('the committed configuration: staging is filled in (OD-37 shares the Synthetos app); production has its provisioned identity database', () => {
  assert.deepEqual(preflightFindings(committed(), 'staging'), []);
  assert.deepEqual(preflightFindings(committed(), 'production'), []);
  // The id production-provision printed (run 48212615519); staging keeps its own database.
  const config = committed();
  assert.equal(config.d1_databases[0].database_id, '99df1d50-4fdb-4d12-b1ee-a146c0589a5d');
  assert.notEqual(config.env.staging.d1_databases[0].database_id, config.d1_databases[0].database_id);
});

test('filled in, both environments pass, each with its own host, database and origin', () => {
  for (const env of ['staging', 'production']) assert.deepEqual(preflightFindings(filled(), env), [], env);
  const config = filled();
  assert.equal(config.vars.ACCOUNT_ORIGIN, `https://${HOSTS.production}`);
  assert.equal(config.env.staging.vars.ACCOUNT_ORIGIN, `https://${HOSTS.staging}`);
  assert.equal(config.env.staging.d1_databases[0].database_name, DATABASE_NAMES.staging);
});

test('D37: the allowlist is the owner\'s numeric GitHub id only, and an empty or malformed one is refused', () => {
  const config = filled();
  assert.equal(config.vars.GITHUB_ALLOWED_IDS, '["231731"]');
  assert.equal(config.env.staging.vars.GITHUB_ALLOWED_IDS, '["231731"]');
  for (const bad of ['[]', '["ril3y"]', '[231731]', 'not json', '["0123"]']) {
    const c = filled();
    c.env.staging.vars.GITHUB_ALLOWED_IDS = bad;
    assert.ok(preflightFindings(c, 'staging').some((f) => f.includes('GITHUB_ALLOWED_IDS')), bad);
    c.vars.GITHUB_ALLOWED_IDS = bad;
    assert.ok(preflightFindings(c, 'production').some((f) => f.includes('GITHUB_ALLOWED_IDS')), bad);
  }
});

test('staging may share the Synthetos app (OD-37); the forum app and a wrong host are refused', () => {
  const a = filled();
  a.env.staging.vars.GITHUB_APP_ID = '5562809';
  a.env.staging.vars.GITHUB_CLIENT_ID = a.vars.GITHUB_CLIENT_ID;
  assert.deepEqual(preflightFindings(a, 'staging'), []);
  a.env.staging.vars.GITHUB_APP_ID = '5559540';
  assert.ok(preflightFindings(a, 'staging').some((f) => f.includes('GITHUB_APP_ID')));
  const b = filled();
  b.vars.GITHUB_APP_ID = '5559540';
  assert.ok(preflightFindings(b, 'production').some((f) => f.includes('GITHUB_APP_ID')));
  const c = filled();
  c.env.staging.routes = [{ pattern: 'accounts.synthetos.com', custom_domain: true }];
  c.env.staging.workers_dev = true;
  assert.ok(preflightFindings(c, 'staging').some((f) => f.includes('routes')));
  assert.ok(preflightFindings(c, 'staging').some((f) => f.includes('workers_dev')));
});

function identityDb() {
  const db = new DatabaseSync(':memory:');
  db.exec('PRAGMA foreign_keys=ON');
  for (const name of readdirSync('migrations').filter((n) => n.endsWith('.sql')).sort()) db.exec(readFileSync(`migrations/${name}`, 'utf8'));
  return db;
}

test('each environment registers exactly one run binding client with its own exact callback, idempotently', () => {
  for (const [env, host] of [['staging', 'staging.run.synthetos.com'], ['production', 'run.synthetos.com']]) {
    const db = identityDb();
    const sql = readFileSync(`clients/${env}.sql`, 'utf8');
    db.exec(sql);
    db.exec(sql);
    const rows = db.prepare("SELECT id,kind,redirect_uris_json,secret_hash FROM oauth_clients WHERE id='run'").all();
    assert.deepEqual(rows.map((r) => ({ ...r })), [{ id: 'run', kind: 'binding', redirect_uris_json: `["https://${host}/auth/callback"]`, secret_hash: null }]);
    assert.doesNotMatch(sql, env === 'staging' ? /"https:\/\/run\.synthetos\.com/ : /staging/);
  }
});

test('the deploy jobs run the preflight before migrations, and register the client after them, before the deploy', () => {
  const { jobs } = JSON.parse(readFileSync('.github/workflows/ci.yml', 'utf8'));
  for (const [name, env] of [['deploy-staging', 'staging'], ['deploy-production', 'production']]) {
    const runs = jobs[name].steps.map((s) => s.run ?? '');
    const at = (needle) => runs.findIndex((r) => r.includes(needle));
    const preflight = at(`node tools/deploy-preflight.mjs payload/wrangler.json ${env}`);
    const migrate = at('d1 migrations apply IDENTITY --remote --config payload/wrangler.json');
    const register = at(`--file payload/clients/${env}.sql`);
    const deploy = at('wrangler deploy --no-bundle --config payload/wrangler.json');
    assert.ok(preflight > 0 && preflight < migrate && migrate < register && register < deploy, name);
  }
  assert.match(readFileSync('tools/build.mjs', 'utf8'), /cpSync\('clients'/);
});

// OD-40 (run docs/ops/owner-decisions.md): staging accounts is public. Before and after the deploy, no Cloudflare
// Access application may cover it and an anonymous request must reach the Worker, not an Access login.
import { checkNoAccessApplications, checkPublicGate, onlyUnreachable, postDeployFindings, publicFindings, STAGING_HOST } from '../staging-public-check.mjs';

const app = (over = {}) => ({ id: 'a1', name: 'accounts-staging', type: 'self_hosted', domain: STAGING_HOST, ...over });

test('no Access application may cover the whole staging host; one that still does is named', () => {
  for (const none of [[], [app({ domain: `${STAGING_HOST}/login` })], [app({ type: 'saas' })], [app({ domain: 'staging.run.synthetos.com' })]]) {
    assert.deepEqual(checkNoAccessApplications(STAGING_HOST, none), []);
  }
  for (const covering of [[app()], [app({ domain: `${STAGING_HOST}/*` })], [app({ domain: '*.synthetos.com' })], [app({ domain: undefined, self_hosted_domains: [STAGING_HOST] })]]) {
    const findings = checkNoAccessApplications(STAGING_HOST, covering);
    assert.equal(findings.length, 1);
    assert.match(findings[0], /'accounts-staging' still covers/);
    assert.match(findings[0], /Zero Trust/);
  }
  assert.match(checkNoAccessApplications(STAGING_HOST, [app({ name: undefined })]).join(), /'a1' still covers/);
  assert.match(checkNoAccessApplications(STAGING_HOST, null).join(), /could not be read/);
  assert.match(checkNoAccessApplications(STAGING_HOST, 'x').join(), /could not be read/);
});

test('an anonymous request must reach the Worker (a 503 from it included); an Access login fails; unreachable passes only before the first deploy, after the API check', () => {
  const url = `https://${STAGING_HOST}/login`;
  assert.deepEqual(checkPublicGate(url, { status: 200, location: null }, false), []);
  assert.deepEqual(checkPublicGate(url, { status: 302, location: '/login' }, false), []);
  assert.deepEqual(checkPublicGate(url, { status: 404, location: null }, false), []);
  assert.match(checkPublicGate(url, { status: 302, location: 'https://synthetos.cloudflareaccess.com/cdn-cgi/access/login' }, false).join(), /still behind Cloudflare Access/);
  assert.match(checkPublicGate(url, { status: 302, location: 'HTTPS://Team.CloudflareAccess.com/x' }, false).join(), /still behind/);
  assert.deepEqual(checkPublicGate(url, { status: 302, location: 'https://cloudflareaccess.com.evil.example/' }, false), []);
  // A fresh accounts-staging answers 503 until the owner installs its secrets: that answer comes from the Worker, so
  // it proves no Access login is in front, and the check must not fail it (a failing check would undo the deploy).
  assert.deepEqual(checkPublicGate(url, { status: 503, location: null }, false), []);
  assert.deepEqual(checkPublicGate(url, 'unreachable', true), []);
  assert.match(checkPublicGate(url, 'unreachable', false).join(), /unreachable/);
});

test('pre- and post-deploy end to end with a stubbed Cloudflare: missing credentials fail, an Access application or login fails, a public host passes', async () => {
  const env = { CLOUDFLARE_API_TOKEN: 't', CLOUDFLARE_ACCOUNT_ID: 'acc' };
  const stub = (apps, probeStatus) => async (url) => {
    if (url.startsWith('https://api.cloudflare.com/')) return Response.json({ success: true, result: apps, result_info: { total_pages: 1 } });
    if (probeStatus === 'down') throw new Error('unreachable');
    return new Response(null, { status: probeStatus, headers: probeStatus === 302 ? { location: 'https://team.cloudflareaccess.com/login' } : {} });
  };
  assert.match((await publicFindings('pre', {}, stub([], 200))).join(), /CLOUDFLARE_API_TOKEN is not set/);
  assert.deepEqual(await publicFindings('pre', env, stub([], 'down')), []);
  assert.match((await publicFindings('pre', env, stub([app()], 'down'))).join(), /still covers/);
  assert.match((await publicFindings('pre', env, stub([], 302))).join(), /still behind/);
  assert.deepEqual(await publicFindings('post', env, stub([], 200)), []);
  assert.deepEqual(await publicFindings('post', env, stub([], 503)), []);
  assert.match((await publicFindings('post', env, stub([], 302))).join(), /still behind/);
  assert.match((await publicFindings('post', env, stub([app()], 200))).join(), /still covers/);
  assert.match((await publicFindings('post', env, stub([], 'down'))).join(), /unreachable/);
});

test('post-deploy waits while the new custom domain is unreachable, but an Access login fails at once', async () => {
  const env = { CLOUDFLARE_API_TOKEN: 't', CLOUDFLARE_ACCOUNT_ID: 'acc' };
  const api = () => Response.json({ success: true, result: [], result_info: { total_pages: 1 } });
  const seq = (answers) => { let n = 0; const probes = []; return { probes, fn: async (url) => {
    if (url.startsWith('https://api.cloudflare.com/')) return api();
    const a = answers[Math.min(Math.floor(n++ / 2), answers.length - 1)];
    probes.push(a);
    if (a === 'down') throw new Error('unreachable');
    return new Response(null, { status: a, headers: a === 302 ? { location: 'https://team.cloudflareaccess.com/login' } : {} });
  } }; };
  const waits = [];
  const wait = async (ms) => { waits.push(ms); };
  const comesUp = seq(['down', 'down', 200]);
  assert.deepEqual(await postDeployFindings(env, comesUp.fn, { attempts: 5, delayMs: 7, wait }), []);
  assert.deepEqual(waits, [7, 7]);
  waits.length = 0;
  assert.match((await postDeployFindings(env, seq(['down', 302]).fn, { attempts: 5, delayMs: 7, wait })).join(), /still behind/);
  assert.deepEqual(waits, [7]);
  waits.length = 0;
  assert.match((await postDeployFindings(env, seq(['down']).fn, { attempts: 3, delayMs: 7, wait })).join(), /unreachable/);
  assert.deepEqual(waits, [7, 7]);
  assert.equal(onlyUnreachable([]), false);
  assert.equal(onlyUnreachable(['x is unreachable', 'Cloudflare API 403: could not list Access applications']), false);
});

test('the staging deploy checks that staging is public before anything else and after the deploy, and rolls back (never deletes) only after a successful deploy whose public check failed', () => {
  const { jobs } = JSON.parse(readFileSync('.github/workflows/ci.yml', 'utf8'));
  const steps = jobs['deploy-staging'].steps;
  const at = (needle) => steps.findIndex((s) => (s.run ?? '').includes(needle));
  const pre = at('node tools/staging-public-check.mjs --pre-deploy');
  const preflight = at('node tools/deploy-preflight.mjs');
  const deploy = at('wrangler deploy --no-bundle');
  const post = at('node tools/staging-public-check.mjs --post-deploy');
  const undo = at('wrangler rollback');
  assert.ok(pre > 0 && pre < preflight && deploy < post && post < undo);
  assert.equal(steps[deploy].id, 'deploy');
  assert.equal(steps[post].id, 'site_smoke');
  assert.equal(steps[undo].run, 'ci/deploy-toolchain/node_modules/.bin/wrangler rollback --config payload/wrangler.json --env staging --yes --message "post-deploy public check failed"');
  assert.equal(steps[undo].if, "failure() && steps.deploy.outcome == 'success' && steps.site_smoke.outcome == 'failure'");
  for (const i of [pre, post, undo]) assert.deepEqual(Object.keys(steps[i].env).sort(), ['CLOUDFLARE_ACCOUNT_ID', 'CLOUDFLARE_API_TOKEN']);
  // OD-40: no step of either deploy job deletes a Worker any more (the deletion existed only for a removed Access application).
  for (const job of Object.values(jobs)) for (const step of job.steps ?? []) assert.doesNotMatch(step.run ?? '', /wrangler delete|undo-staging/);
});


test('D1 credentials appear only on exact migration, client-registration and backup-provision steps', () => {
  const workflow = JSON.parse(readFileSync('.github/workflows/ci.yml', 'utf8'));
  const databaseSecret = '${{ secrets.CLOUDFLARE_D1_API_TOKEN }}';
  assert.doesNotMatch(JSON.stringify({ ...workflow, jobs: undefined }), /CLOUDFLARE_D1_API_TOKEN/);
  for (const [name, job] of Object.entries(workflow.jobs)) {
    assert.doesNotMatch(JSON.stringify({ ...job, steps: undefined }), /CLOUDFLARE_D1_API_TOKEN/);
    const isDeploy = ['deploy-staging', 'deploy-production'].includes(name);
    const environment = name === 'deploy-staging' ? 'staging' : 'production';
    const flags = `--remote --config payload/wrangler.json${environment === 'staging' ? ' --env staging' : ''}`;
    const prefix = 'ci/deploy-toolchain/node_modules/.bin/wrangler d1';
    const commands = [
      `${prefix} migrations apply IDENTITY ${flags}`,
      `${prefix} execute IDENTITY ${flags} --file payload/clients/${environment}.sql`,
    ];
    const databaseSteps = job.steps.filter(step => commands.includes(step.run));
    assert.equal(databaseSteps.length, isDeploy ? 2 : 0, name);
    for (const step of job.steps) {
      if (isDeploy && commands.includes(step.run)) {
        assert.deepEqual(Object.keys(step).sort(), ['env', 'name', 'run']);
        assert.deepEqual(step.env, {
          CLOUDFLARE_API_TOKEN: databaseSecret,
          CLOUDFLARE_ACCOUNT_ID: '${{ vars.CLOUDFLARE_ACCOUNT_ID }}',
        });
      } else if (isDeploy && step.run === `node tools/backups/provision-worker.mjs ${environment}`) {
        assert.deepEqual(step, { name: 'Provision private backup resources', id: 'backups', run: `node tools/backups/provision-worker.mjs ${environment}`, env: {
          CLOUDFLARE_ACCOUNT_ID: '${{ vars.CLOUDFLARE_ACCOUNT_ID }}',
          CLOUDFLARE_D1_API_TOKEN: databaseSecret,
          CLOUDFLARE_API_TOKEN: '${{ secrets.CLOUDFLARE_API_TOKEN }}',
        } });
      } else {
        assert.doesNotMatch(JSON.stringify(step), /CLOUDFLARE_D1_API_TOKEN/);
        assert.doesNotMatch(step.run ?? '', /wrangler d1 /);
      }
    }
  }
});

test('backup failures never trigger site undo and retain their own failed-job summary', () => {
  const { jobs } = JSON.parse(readFileSync('.github/workflows/ci.yml', 'utf8'));
  const undo = jobs['deploy-staging'].steps.find(s => (s.run ?? '').includes('wrangler rollback'));
  const watched = [...undo.if.matchAll(/steps\.(\w+)\.outcome == 'failure'/g)].map(m => m[1]);
  for (const failed of ['deploy', 'site_smoke', 'backups', 'backup_deploy']) assert.equal(watched.includes(failed), failed === 'site_smoke');
  assert.match(undo.if, /steps\.deploy\.outcome == 'success'/);
  for (const environment of ['staging', 'production']) {
    const steps = jobs[`deploy-${environment}`].steps;
    assert.equal(steps.find(s => s.name === 'Deploy attested private backup Worker').id, 'backup_deploy');
    const report = steps.find(s => s.name === 'Report backup failure without undoing the site');
    assert.equal(report.if, "failure() && (steps.backups.outcome == 'failure' || steps.backup_deploy.outcome == 'failure')");
    assert.equal(report.run, `echo 'Backups failed; the site deploy is unaffected.' >> "$GITHUB_STEP_SUMMARY"`);
  }
});

test('open signup defaults off and production preflight keeps it off', () => {
  const config = filled();
  assert.equal(config.vars.OPEN_SIGNUP, 'false');
  assert.equal(config.env.staging.vars.OPEN_SIGNUP, 'false');
  delete config.vars.OPEN_SIGNUP;
  assert.deepEqual(preflightFindings(config, 'production'), []);
  for (const value of ['true', 'TRUE', true]) {
    config.vars.OPEN_SIGNUP = value;
    assert.ok(preflightFindings(config, 'production').some(f => f.includes('OPEN_SIGNUP')));
  }
});
