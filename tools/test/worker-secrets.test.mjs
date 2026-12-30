import assert from 'node:assert/strict';
import { readFileSync, readdirSync } from 'node:fs';
import test from 'node:test';
import { PLANS, randomKey, setMissingSecrets, signingJwk } from '../worker-secrets.mjs';

const env = { CLOUDFLARE_API_TOKEN: 't', CLOUDFLARE_ACCOUNT_ID: 'acc', GITHUB_CLIENT_SECRET: 'client-secret', GITHUB_WEBHOOK_SECRET: 'é'.repeat(16) };
const stub = (existing, { listStatus = 200, putStatus = 200 } = {}) => {
  const puts = [];
  const fn = async (url, init = {}) => {
    if ((init.method ?? 'GET') === 'GET') return Response.json({ success: listStatus === 200, result: existing.map((name) => ({ name })) }, { status: listStatus });
    puts.push({ url, ...JSON.parse(init.body) });
    return Response.json({ success: putStatus === 200 }, { status: putStatus });
  };
  return { fn, puts };
};

test('generated keys are 32 random bytes in base64url, and the signing key is a private P-256 JWK', () => {
  const k = randomKey();
  assert.match(k, /^[A-Za-z0-9_-]{43}$/);
  assert.notEqual(randomKey(), k);
  const jwk = JSON.parse(signingJwk());
  assert.equal(jwk.kty, 'EC');
  assert.equal(jwk.crv, 'P-256');
  assert.equal(typeof jwk.d, 'string');
});

test('missing keys are set and existing session keys survive a rerun', async () => {
  const { fn, puts } = stub(['FORM_KEY', 'RATE_KEY']);
  const r = await setMissingSecrets('accounts-staging', env, fn);
  assert.deepEqual(r.kept, ['FORM_KEY', 'RATE_KEY']);
  assert.deepEqual(r.set.sort(), ['GITHUB_CLIENT_SECRET', 'GITHUB_WEBHOOK_SECRET', 'ID_TOKEN_PRIVATE_JWK', 'OAUTH_STATE_KEY']);
  assert.deepEqual(r.problems, []);
  assert.ok(puts.every((p) => p.url === 'https://api.cloudflare.com/client/v4/accounts/acc/workers/scripts/accounts-staging/secrets' && p.type === 'secret_text'));
  assert.equal(puts.find((p) => p.name === 'GITHUB_CLIENT_SECRET').text, 'client-secret');
  assert.equal(new Set(puts.map((p) => p.text)).size, puts.length);
});

for (const script of ['accounts', 'accounts-staging']) {
  test(script + ' writes the protected webhook secret even over an existing value', async () => {
    const { fn, puts } = stub(Object.keys(PLANS[script]));
    const result = await setMissingSecrets(script, env, fn);
    assert.deepEqual(result.problems, []);
    assert.deepEqual(result.set, ['GITHUB_WEBHOOK_SECRET']);
    assert.equal(puts.length, 1);
    assert.equal(puts[0].text, env.GITHUB_WEBHOOK_SECRET);
    assert.ok(!JSON.stringify(result).includes(env.GITHUB_WEBHOOK_SECRET));
  });

  for (const [label, value, expected] of [['missing', undefined, /APP_WEBHOOK_SECRET.*missing/],
    ['empty', '', /APP_WEBHOOK_SECRET.*missing/], ['short', 'é'.repeat(15) + 'a', /32 UTF-8 bytes/]]) {
    test(script + ' refuses webhook input (' + label + ') without generating a replacement', async () => {
      for (const existing of [[], Object.keys(PLANS[script])]) {
        const { fn, puts } = stub(existing);
        const result = await setMissingSecrets(script, { ...env, GITHUB_WEBHOOK_SECRET: value }, fn);
        assert.match(result.problems.join(), expected);
        assert.ok(!puts.some(put => put.name === 'GITHUB_WEBHOOK_SECRET'));
        assert.ok(!result.kept.includes('GITHUB_WEBHOOK_SECRET'));
        if (value) assert.ok(!JSON.stringify(result).includes(value));
      }
    });
  }
}

test('a missing outside value, an unknown Worker, missing credentials, and API refusals are reported, by name only', async () => {
  const noClient = await setMissingSecrets('accounts-staging', { ...env, GITHUB_CLIENT_SECRET: '' }, stub([]).fn);
  assert.match(noClient.problems.join(), /APP_CLIENT_SECRET is missing for GITHUB_CLIENT_SECRET/);
  assert.equal(noClient.set.length, 5);
  assert.match((await setMissingSecrets('nope', env, stub([]).fn)).problems.join(), /no secret plan/);
  assert.match((await setMissingSecrets('accounts-staging', {}, stub([]).fn)).problems.join(), /CLOUDFLARE_API_TOKEN is not set/);
  assert.match((await setMissingSecrets('accounts-staging', env, stub([], { listStatus: 404 }).fn)).problems.join(), /could not list the secrets of accounts-staging/);
  const refused = await setMissingSecrets('accounts-staging', env, stub([], { putStatus: 403 }).fn);
  assert.equal(refused.set.length, 0);
  assert.ok(refused.problems.every((p) => !p.includes('client-secret')));
});

test('run-staging gets only its two generated sign-in keys', async () => {
  const { fn, puts } = stub([]);
  const r = await setMissingSecrets('run-staging', { CLOUDFLARE_API_TOKEN: 't', CLOUDFLARE_ACCOUNT_ID: 'acc' }, fn);
  assert.deepEqual(r.set, ['RUN_STATE_KEY', 'RUN_RATE_KEY']);
  assert.ok(puts.every((p) => p.url.endsWith('/workers/scripts/run-staging/secrets') && /^[A-Za-z0-9_-]{43}$/.test(p.text)));
});

test('the plan covers every secret the accounts Worker requires', () => {
  const root = 'workers/accounts/src';
  const app = readdirSync(root, { recursive: true })
    .filter(file => file.endsWith('.ts') && !file.endsWith('.d.ts'))
    .map(file => readFileSync(`${root}/${file}`, 'utf8')).join('\n');
  for (const name of Object.keys(PLANS['accounts-staging'])) assert.match(app, new RegExp(`env\\.${name}\\b`));
});

test('the staging-secrets workflow is manual, staging-only, and scopes GitHub secrets to accounts-staging', () => {
  const wf = JSON.parse(readFileSync('.github/workflows/staging-secrets.yml', 'utf8'));
  assert.deepEqual(Object.keys(wf.on), ['workflow_dispatch']);
  const job = wf.jobs['set-staging-secrets'];
  assert.equal(job.environment, 'staging');
  assert.deepEqual(wf.on.workflow_dispatch.inputs.worker.options, Object.keys(PLANS).filter(name => name.endsWith('-staging')));
  assert.equal(wf.on.workflow_dispatch.inputs.worker.type, 'choice');
  assert.equal(job.steps.length, 4);
  for (const step of job.steps.slice(0, 2)) assert.doesNotMatch(JSON.stringify(step), /secrets/);
  const [accounts, run] = job.steps.slice(2);
  const shared = {
    CLOUDFLARE_API_TOKEN: '${{ secrets.CLOUDFLARE_API_TOKEN }}',
    CLOUDFLARE_ACCOUNT_ID: '${{ vars.CLOUDFLARE_ACCOUNT_ID }}',
    WORKER: '${{ inputs.worker }}',
  };
  for (const step of [accounts, run]) assert.equal(step.run, 'node tools/worker-secrets.mjs "$WORKER"');
  assert.equal(accounts.if, "inputs.worker == 'accounts-staging'");
  assert.deepEqual(accounts.env, {
    ...shared,
    GITHUB_CLIENT_SECRET: '${{ secrets.APP_CLIENT_SECRET }}',
    GITHUB_WEBHOOK_SECRET: '${{ secrets.APP_WEBHOOK_SECRET }}',
  });
  assert.equal(run.if, "inputs.worker == 'run-staging'");
  assert.deepEqual(run.env, shared);
  for (const scope of [wf, job]) assert.doesNotMatch(JSON.stringify(scope.env ?? {}), /secrets\./);
  assert.doesNotMatch(JSON.stringify(wf), /production/);
});

test('production generates independent keys and refreshes only the webhook secret on rerun', async () => {
  for (const script of ['accounts', 'run']) {
    assert.equal(PLANS[script], PLANS[`${script}-staging`]);
    const production = stub([]), staging = stub([]);
    const productionEnv = { ...env, GITHUB_CLIENT_SECRET: 'production-client-secret', GITHUB_WEBHOOK_SECRET: 'p'.repeat(32) };
    const result = await setMissingSecrets(script, productionEnv, production.fn);
    await setMissingSecrets(`${script}-staging`, env, staging.fn);
    assert.deepEqual(result.problems, []);
    assert.equal(production.puts.length, Object.keys(PLANS[script]).length);
    for (const put of production.puts) {
      assert.ok(put.url.endsWith(`/workers/scripts/${script}/secrets`));
      assert.notEqual(put.text, staging.puts.find(p => p.name === put.name).text);
      if (put.name === 'GITHUB_CLIENT_SECRET') assert.equal(put.text, 'production-client-secret');
      else if (put.name === 'GITHUB_WEBHOOK_SECRET') assert.equal(put.text, productionEnv.GITHUB_WEBHOOK_SECRET);
      else if (put.name === 'ID_TOKEN_PRIVATE_JWK') assert.equal(JSON.parse(put.text).crv, 'P-256');
      else assert.match(put.text, /^[A-Za-z0-9_-]{43}$/);
      assert.ok(!JSON.stringify(result).includes(put.text));
    }
    const kept = stub(Object.keys(PLANS[script]));
    const rerun = await setMissingSecrets(script, productionEnv, kept.fn);
    assert.deepEqual(rerun.problems, []); assert.equal(kept.puts.length, script === 'accounts' ? 1 : 0);
    const missing = stub([]);
    const noClient = await setMissingSecrets(script, { CLOUDFLARE_API_TOKEN: 't', CLOUDFLARE_ACCOUNT_ID: 'acc' }, missing.fn);
    assert.equal(noClient.problems.length, script === 'accounts' ? 2 : 0);
    assert.equal(missing.puts.length, script === 'accounts' ? 4 : 2);
  }
});
test('production-secrets is manual, main-only, production protected, with scoped environment secrets and no output of values', () => {
  const wf = JSON.parse(readFileSync('.github/workflows/production-secrets.yml', 'utf8'));
  assert.deepEqual(Object.keys(wf.on), ['workflow_dispatch']);
  assert.deepEqual(wf.on.workflow_dispatch.inputs.worker.options, ['accounts', 'run']);
  const job = wf.jobs['set-production-secrets'];
  assert.equal(job.environment, 'production'); assert.equal(job.if, "github.ref == 'refs/heads/main'");
  assert.deepEqual(job.permissions, { contents: 'read' });
  assert.equal(job.steps.length, 4);
  for (const step of job.steps.slice(0, 2)) { assert.match(step.uses, /@[0-9a-f]{40}$/); assert.doesNotMatch(JSON.stringify(step), /secrets/); }
  for (const [index, script] of ['accounts', 'run'].entries()) {
    const step = job.steps[index + 2];
    assert.equal(step.if, `inputs.worker == '${script}'`);
    assert.equal(step.run, 'node tools/worker-secrets.mjs "$WORKER"');
    assert.deepEqual(Object.keys(step.env).sort(), ['CLOUDFLARE_API_TOKEN', 'CLOUDFLARE_ACCOUNT_ID', 'WORKER', ...(script === 'accounts' ? ['GITHUB_CLIENT_SECRET', 'GITHUB_WEBHOOK_SECRET'] : [])].sort());
    if (script === 'accounts') assert.equal(step.env.GITHUB_WEBHOOK_SECRET, '${{ secrets.APP_WEBHOOK_SECRET }}');
    if (script === 'accounts') assert.equal(step.env.GITHUB_CLIENT_SECRET, '${{ secrets.APP_CLIENT_SECRET }}');
  }
  assert.doesNotMatch(JSON.stringify(wf), /staging|echo|printenv/);
});
