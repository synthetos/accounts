import { base64url, decodeBase64url, utf8 } from '../../../packages/auth-core/src/encoding.ts';
import type { Env } from './app.ts';
import { check } from './security.ts';

interface PublicKey extends JsonWebKey { kid: string; alg: 'ES256'; use: 'sig'; kty: 'EC'; crv: 'P-256'; x: string; y: string }
async function publicJwk(value: JsonWebKey): Promise<PublicKey> {
  check(value.kty === 'EC' && value.crv === 'P-256' && typeof value.x === 'string' && typeof value.y === 'string' &&
    decodeBase64url(value.x).length === 32 && decodeBase64url(value.y).length === 32, 503, 'service_unavailable');
  // RFC 7638: required public EC members only, in lexicographic member order.
  const canonical = JSON.stringify({ crv: 'P-256', kty: 'EC', x: value.x, y: value.y });
  const kid = base64url(new Uint8Array(await crypto.subtle.digest('SHA-256', utf8(canonical))));
  return { kty: 'EC', crv: 'P-256', x: value.x, y: value.y, kid, alg: 'ES256', use: 'sig' };
}
export async function signing(env: Env): Promise<{ privateKey: CryptoKey; kid: string; keys: PublicKey[] }> {
  check(env.ID_TOKEN_PRIVATE_JWK, 503, 'service_unavailable');
  const jwk = JSON.parse(env.ID_TOKEN_PRIVATE_JWK) as JsonWebKey;
  const current = await publicJwk(jwk);
  check(typeof jwk.d === 'string' && decodeBase64url(jwk.d).length === 32, 503, 'service_unavailable');
  const privateKey = await crypto.subtle.importKey('jwk', { ...current, d: jwk.d }, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign']);
  const publicKey = await crypto.subtle.importKey('jwk', current, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify']);
  // Refuse inconsistent private/public coordinates before any one-use code is consumed.
  const proof = utf8('synthetos-signing-key-check');
  check(await crypto.subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, publicKey,
    await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, privateKey, proof), proof), 503, 'service_unavailable');
  const keys = [current];
  if (env.ID_TOKEN_PREVIOUS_JWKS) await publish(keys,env.ID_TOKEN_PREVIOUS_JWKS,4);
  if (env.ID_TOKEN_NEXT_JWKS !== undefined) await publish(keys,env.ID_TOKEN_NEXT_JWKS,1);
  return { privateKey, kid: current.kid, keys };
}

async function publish(keys:PublicKey[], raw:string, limit:number) {
  const entries: unknown = JSON.parse(raw);
  check(Array.isArray(entries) && entries.length <= limit, 503, 'service_unavailable');
  for (const entry of entries as (JsonWebKey & { kid?: string })[]) {
    check(entry && entry.d === undefined, 503, 'service_unavailable');
    const published = await publicJwk(entry);
    check((entry.kid === undefined || entry.kid === published.kid) && !keys.some((k) => k.kid === published.kid), 503, 'service_unavailable');
    await crypto.subtle.importKey('jwk', published, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify']);
    keys.push(published);
  }
}
