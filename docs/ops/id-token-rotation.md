# Rotate the Accounts ID token signing key

The Accounts owner approves the rotation. The release operator publishes keys through protected CI. Rehearse in staging first. Use separate keys per environment.

**Current blocker.** [worker-secrets.mjs](../../tools/worker-secrets.mjs) creates a missing private key and preserves an existing one. Rerunning provisioning cannot rotate keys. Before starting, obtain a reviewed CI job that can stage the public set and then switch all three settings in one Worker version. Require a tested rollback to the staged version. Follow [production approvals](../production-provisioning.md). Never delete the signing secret to force generation.

1. **Prepare.** Record the current public key and kid from the environment’s issuer at /jwks. Generate the next P-256 private JWK in protected CI and retain it securely for the switch. Publish only its public fields. Keep private material out of logs, source and artifacts.
2. **Publish ahead.** Keep ID_TOKEN_PRIVATE_JWK unchanged. Set ID_TOKEN_NEXT_JWKS to a JSON array containing just the next public JWK. Omit private fields and let the Worker derive the kid. Preserve the retired keys in ID_TOKEN_PREVIOUS_JWKS. If all four slots are needed for overlap, postpone the switch until one can safely retire.
3. **Check.** Fetch /jwks from the trusted issuer. Require HTTP 200 and match each expected public x and y pair to a distinct kid. The current signer is first. Verify the keys are ES256, EC, P-256 and public only. Record the kids. Wait at least 3 hours after publication and confirm active relying parties have refreshed before switching. Include Run’s pendant cache where enabled.
4. **Switch together.** In one release, set ID_TOKEN_PRIVATE_JWK to the new private JWK, clear ID_TOKEN_NEXT_JWKS and add the old public JWK to ID_TOKEN_PREVIOUS_JWKS. Separate writes can duplicate the active kid and make signing and /jwks unavailable. Verify the new kid is first, both keys remain and a fresh sign-in verifies under the new kid. On failure restore the staged version with both public keys.
5. **Retire.** Keep the old public key for at least ten minutes after the last old signer stops, longer if a relying party needs it. Remove only that entry. Recheck /jwks and sign-in. Apply the same overlap to the displaced key after rollback.

Verifiers accept current, previous and next alike. Only the current private key signs.

## Emergency removal

Run’s staging pendant cache refreshes at the start of each hour. After emergency removal, Run can still accept the removed key for up to an hour under normal operation. A failed refresh preserves the last good set and can extend this window. Verify that the next successful refresh removed the key.

There is no operator command to force a refresh. Deploying fills only an empty cache. An unknown key id requests a background refresh at most once a minute. A known, removed key does not trigger that check. Production refresh and deploy fill stay off until the production pendant is enabled in the same change.

See [signing contract](../RP_CONTRACT.md#identity-and-signing) and [Worker key checks](../../workers/accounts/src/oidc.ts).
