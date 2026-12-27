import { createFormToken } from '../../../packages/auth-core/src/index.ts';
import type { IdentityProvider } from '../../../packages/idp/src/index.ts';
import type { Guards } from './middleware/guards.ts';
import { check, seal, unseal } from './security.ts';

// Issue and verify forms against the same request time and signing key.
export function sessionForms(now: number, formKey: CryptoKey, guards: Guards) {
  return {
    now,
    formKey,
    token: (subject: string, action: string) => createFormToken(formKey, subject, action, now),
    read: async () => new URLSearchParams(await guards.body('account')),
    verify: (subject: string, action: string, body: URLSearchParams) => guards.form(subject, action, body),
    limitLogin: () => guards.rate.login(),
    limitManagement: (id: string) => guards.rate.management(id),
  };
}

export type SessionForms = ReturnType<typeof sessionForms>;

// Bind state to the configured origin and the individual flow's nonce and purpose.
export function oauthFlow(origin: string, provider: IdentityProvider, stateKey: CryptoKey, clock: () => number) {
  return {
    origin,
    callback: `${origin}/auth/github/callback`,
    provider,
    encrypt: (value: string, binding: string) => seal(value, stateKey, `${origin}|${binding}`),
    decrypt: (value: string, binding: string) => unseal(value, stateKey, `${origin}|${binding}`),
    verifiedAt(now: number, created: number) {
      const finishedAt = clock();
      check(Number.isSafeInteger(finishedAt) && finishedAt >= now && finishedAt < created + 600, 403, 'verification_refused');
      return finishedAt;
    },
  };
}

export type OAuthFlow = ReturnType<typeof oauthFlow>;
