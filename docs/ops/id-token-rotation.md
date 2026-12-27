# Rotate the Accounts ID token signing key

The Accounts owner approves the rotation. The release operator publishes keys through protected CI. Rehearse in staging first. Use separate keys per environment.

**Current blocker.** [worker-secrets.mjs](../../tools/worker-secrets.mjs) creates a missing private key, preserves an existing one and has no plan for ID_TOKEN_PREVIOUS_JWKS. Rerunning provisioning cannot rotate keys. Before starting, obtain a reviewed CI job that can stage the public set and then switch both settings in one Worker version. Require a tested rollback to the staged version. Follow [production approvals](../production-provisioning.md). Never delete the signing secret to force generation.

1. **Prepare.** Record the current public key and kid from the environment’s issuer at /jwks. Generate the next P-256 private JWK in protected CI and retain it securely for the switch. Publish only its public fields. Keep private material out of logs, source and artifacts.
2. **Publish ahead.** Keep ID_TOKEN_PRIVATE_JWK unchanged. Add the next public JWK to ID_TOKEN_PREVIOUS_JWKS, a JSON array of up to four distinct additional public keys. Preserve any keys still in their overlap window. Omit private fields and let the Worker derive each kid.
3. **Check.** Fetch /jwks from the trusted issuer. Require HTTP 200 and match each expected public x and y pair to a distinct kid. The current signer is first. Verify both keys are ES256, EC, P-256 and public only. Record the two kids. Wait until relying parties have refreshed their key sets before switching.
4. **Switch together.** Set ID_TOKEN_PRIVATE_JWK to the next private JWK and replace its public entry in ID_TOKEN_PREVIOUS_JWKS with the old public key in the same release. Separate writes can duplicate the active kid and make signing and /jwks unavailable. Verify the new kid is first, both keys remain and a fresh sign-in verifies under the new kid. On failure restore the staged version with both public keys.
5. **Retire.** Keep the old public key for at least ten minutes after the last old signer stops, longer if a relying party needs it. Remove only that entry. Recheck /jwks and sign-in. Apply the same overlap to the displaced key after rollback.

See [signing contract](../RP_CONTRACT.md#identity-and-signing) and [Worker key checks](../../workers/accounts/src/oidc.ts).
