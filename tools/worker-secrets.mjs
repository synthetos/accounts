// CI only (D39). Keep existing session and signing keys. Always synchronize the GitHub
// webhook secret with the protected environment. Report names only, never values.
//
//   node tools/worker-secrets.mjs <script-name>
//
// Requires CLOUDFLARE_API_TOKEN (Workers Scripts Edit) and CLOUDFLARE_ACCOUNT_ID.
// Workflows map protected APP_* secrets to the matching GITHUB_* Worker names.
// Exit 0 on success, 1 on provisioning errors, 2 on bad usage.

import { generateKeyPairSync, randomBytes } from 'node:crypto';

/** A 32-byte random key, base64url without padding (the runbook's `openssl rand 32 | base64 | tr ...`). */
export const randomKey = () => randomBytes(32).toString('base64url');

/** A fresh P-256 private key as a JWK string, for signing ID tokens. */
export const signingJwk = () => JSON.stringify(generateKeyPairSync('ec', { namedCurve: 'P-256' }).privateKey.export({ format: 'jwk' }));

/** Both environments use the same plan, with independent generated keys. */
const ACCOUNTS_PLAN = {
  GITHUB_CLIENT_SECRET: { fromEnv: true },
  OAUTH_STATE_KEY: { generate: randomKey },
  FORM_KEY: { generate: randomKey },
  RATE_KEY: { generate: randomKey },
  GITHUB_WEBHOOK_SECRET: { fromEnv: true, replace: true, minBytes: 32 },
  ID_TOKEN_PRIVATE_JWK: { generate: signingJwk },
};
const RUN_PLAN = {
  RUN_STATE_KEY: { generate: randomKey },
  RUN_RATE_KEY: { generate: randomKey },
};
export const PLANS = {
  accounts: ACCOUNTS_PLAN,
  run: RUN_PLAN,
  'accounts-staging': ACCOUNTS_PLAN,
  'run-staging': RUN_PLAN,
};

async function api(fetchFn, token, url, init = {}) {
  const res = await fetchFn(url, { ...init, headers: { authorization: `Bearer ${token}`, 'content-type': 'application/json' }, signal: AbortSignal.timeout(15_000) });
  const body = await res.json().catch(() => null);
  return { ok: res.ok && body?.success === true, status: res.status, body };
}

/** Set missing secrets and synchronize the webhook secret; returns { set, kept, problems } (names only). */
export async function setMissingSecrets(script, env, fetchFn = fetch) {
  const plan = PLANS[script];
  if (plan === undefined) return { set: [], kept: [], problems: [`no secret plan for ${script}`] };
  const missing = ['CLOUDFLARE_API_TOKEN', 'CLOUDFLARE_ACCOUNT_ID'].filter((k) => (env[k] ?? '') === '');
  if (missing.length > 0) return { set: [], kept: [], problems: missing.map((k) => `${k} is not set for this step`) };
  const token = env.CLOUDFLARE_API_TOKEN;
  const base = `https://api.cloudflare.com/client/v4/accounts/${encodeURIComponent(env.CLOUDFLARE_ACCOUNT_ID)}/workers/scripts/${encodeURIComponent(script)}/secrets`;
  const listed = await api(fetchFn, token, base);
  if (!listed.ok || !Array.isArray(listed.body?.result)) return { set: [], kept: [], problems: [`Cloudflare API ${listed.status}: could not list the secrets of ${script} (is it deployed?)`] };
  const have = new Set(listed.body.result.map((s) => s?.name));
  const set = [];
  const kept = [];
  const problems = [];
  for (const [name, how] of Object.entries(plan)) {
    if (have.has(name) && !how.replace) {
      kept.push(name);
      continue;
    }
    const text = how.fromEnv ? (env[name] ?? '') : how.generate();
    if (text === '') {
      problems.push(`${name.replace('GITHUB_', 'APP_')} is missing for ${name}`);
      continue;
    }
    if (how.minBytes && Buffer.byteLength(text, 'utf8') < how.minBytes) {
      problems.push(`APP_WEBHOOK_SECRET must contain at least ${how.minBytes} UTF-8 bytes`);
      continue;
    }
    const put = await api(fetchFn, token, base, { method: 'PUT', body: JSON.stringify({ name, text, type: 'secret_text' }) });
    if (put.ok) set.push(name);
    else problems.push(`Cloudflare API ${put.status}: could not set ${name}`);
  }
  return { set, kept, problems };
}

async function main(argv) {
  if (argv.length !== 1) {
    process.stderr.write('usage: node tools/worker-secrets.mjs <script-name>\n');
    return 2;
  }
  const { set, kept, problems } = await setMissingSecrets(argv[0], process.env);
  if (set.length > 0) process.stdout.write(`set: ${set.join(', ')}\n`);
  if (kept.length > 0) process.stdout.write(`already there, left alone: ${kept.join(', ')}\n`);
  for (const p of problems) process.stderr.write(`problem: ${p}\n`);
  return problems.length > 0 ? 1 : 0;
}

if (import.meta.url === `file://${process.argv[1]}`) process.exitCode = await main(process.argv.slice(2));
