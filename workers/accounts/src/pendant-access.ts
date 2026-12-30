import { base64url, utf8 } from '../../../packages/auth-core/src/encoding.ts';
import type { Env } from './app.ts';
import { check } from './security.ts';
import { signing } from './signing.ts';

export const ACCESS_SECONDS = 300;
const clients = { android:'run-pendant-android', ios:'run-pendant-ios' } as const;
const environments = [
  { issuer:'https://accounts.synthetos.com', audience:'https://run.synthetos.com/api/pendant', clients },
  { issuer:'https://staging.accounts.synthetos.com', audience:'https://staging.run.synthetos.com/api/pendant', clients },
] as const;

type AccessSession = { platform:keyof typeof clients; client:string; sub:string; sid:string };

export function pendantConfig(env:Env) {
  const config = environments.find(entry=>entry.issuer === env.ACCOUNT_ORIGIN);
  check(config,503,'service_unavailable');
  return config;
}

function encoded(value:object) {
  return base64url(utf8(JSON.stringify(value)));
}

/** Only the stored session and its registered platform supply subject, session and client. */
export async function signAccessToken(env:Env, session:AccessSession, now:number,
  signer?:Awaited<ReturnType<typeof signing>>):Promise<string> {
  const config = pendantConfig(env);
  check(Number.isSafeInteger(now) && now >= 0 && Number.isSafeInteger(now+ACCESS_SECONDS));
  check(session.platform === 'android' || session.platform === 'ios');
  check(session.client === config.clients[session.platform]);
  check(typeof session.sub === 'string' && /^usr_[0-7][0-9A-HJKMNP-TV-Z]{25}$/.test(session.sub));
  check(typeof session.sid === 'string' && session.sid.length > 0);
  const {privateKey,kid} = signer ?? await signing(env);
  const header = encoded({alg:'ES256',typ:'at+jwt',kid});
  const payload = encoded({
    iss:config.issuer, aud:config.audience, sub:session.sub,
    client_id:config.clients[session.platform], scope:'run.pendant', sid:session.sid,
    jti:base64url(crypto.getRandomValues(new Uint8Array(16))), iat:now, exp:now+ACCESS_SECONDS,
  });
  const input = header+'.'+payload;
  const signature = await crypto.subtle.sign({name:'ECDSA',hash:'SHA-256'},privateKey,utf8(input));
  return input+'.'+base64url(new Uint8Array(signature));
}
