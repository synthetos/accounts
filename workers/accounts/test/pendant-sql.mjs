import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

export const PHONES = [['android','run-pendant-android'],['ios','run-pendant-ios']];
export const stagingCallback = platform => 'https://staging.run.synthetos.com/auth/pendant/'+platform;

/** The file's statements, one per D1 call, as `wrangler d1 execute --file` may send them. */
export function statements(file) {
  const text = readFileSync(file,'utf8').split('\n').filter(line=>!line.trimStart().startsWith('--')).join('\n');
  const parts = text.split(/;\s*(?:\n|$)/).map(s=>s.trim()).filter(Boolean);
  // Keep the split honest: no literal in these files may hold a statement separator.
  for (const part of parts) assert.ok(!part.includes(';'),part);
  return parts;
}

/** Runs the first `count` statements one at a time, stopping at the first failure as the deploy step does. */
export function applyPrefix(db,file,count=Infinity) {
  for (const sql of statements(file).slice(0,count)) db.exec(sql);
}

/** Like applyPrefix, but keeps going after a failure and returns the errors. */
export function applyEach(db,file) {
  const errors = [];
  for (const sql of statements(file)) {
    try { db.exec(sql); } catch (error) { errors.push(error); }
  }
  return errors;
}

export const phoneRows = db => db.prepare(`SELECT c.id,c.name,c.kind,c.redirect_uris_json,c.secret_hash,c.backchannel_logout_uri,p.platform
  FROM oauth_clients c LEFT JOIN public_clients p ON p.client=c.id WHERE c.id LIKE 'run-pendant-%' ORDER BY c.id`).all().map(r=>({...r}));

/** Status of /authorize for one phone id and its staging callback, with the phone scope and with plain openid. */
async function authorizeStatuses(f,platform,id) {
  const out = [];
  for (const scope of ['openid run.pendant','openid']) {
    const {params} = await f.params(id);
    params.set('scope',scope);
    params.set('redirect_uri',stagingCallback(platform));
    const response = await f.call('/authorize?'+params,{headers:{Cookie:f.accountCookie}});
    out.push(response.status);
  }
  return out;
}

/** True when /authorize issues a code to the phone callback for this id under either scope. */
export async function usable(f,platform,id) {
  return (await authorizeStatuses(f,platform,id)).includes(303);
}
