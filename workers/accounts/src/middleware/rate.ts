import { key, keyedHash } from '../security.ts';
import { Store, type IdentityDatabase } from '../store.ts';
import type { OidcStore } from '../oidc-store.ts';

interface RateContext {
  readonly store: Store;
  readonly rateKey: string;
  readonly now: number;
}

// Charge only at the original decision points. Failed form checks never consume a bucket.
export function rateLimits(request: Request, db: IdentityDatabase, { store, rateKey, now }: RateContext) {
  // CF-Connecting-IP is set by Cloudflare. Missing metadata shares one fail-safe bucket.
  const ip = () => request.headers.get('CF-Connecting-IP') ?? 'missing-edge-ip';
  const bucket = async (value: string) => keyedHash(value, await key(rateKey, 'HMAC'));
  return {
    login: async () => store.rateLimit(await bucket(ip()), now),
    phone: async () => {
      const address = await bucket('token:' + ip());
      await store.checkPhoneLimit(address,now);
      return {address,charge:() => store.chargePhoneFailure(address,now)};
    },
    authorize: async () => new Store(db).rateLimit(await bucket('authorize:' + ip()), now),
    management: async (id: string) => new Store(db).rateLimit(await bucket('management:' + id), now),
    people: (id: string) => new Store(db).rateLimit('people:' + id, now),
    introspect: (client: OidcStore, id: string) => client.limitIntrospection(id, now),
  };
}
