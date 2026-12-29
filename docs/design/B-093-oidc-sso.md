# B-093 OIDC single sign on, end to end (design first)

Status: DRAFT 2026-12-15 by Claude. Needs Gemini hostile review before APPROVED.

1. Problem and goal
Audit area A1 (finding 5) found that handleOIDCCallback in internal/server/api/stepup.go always answers 400 invalid or expired OIDC login state. Provider settings (table oidc_providers, migration 0006) and Client portal SSO pages exist, so SSO looks finished in the console but nobody can sign in with it. Goal: a complete, safe authorization code flow with PKCE for MSP SSO and per Client SSO, for existing admins and for invited users, with no account takeover path.

2. Measured baseline (commit 5d41010)
1. Building blocks already exist in internal/server/oidc: BoundTransactionStore (Begin, Finish, in memory, max 256 entries), Provider.VerifyIDToken(raw, nonce, now), Provider.SetJWKS, VerifyIdentityForInvite and VerifyIdentityForInviteWithScope, NewSafeHTTPClient (SSRF safe dialer), ValidateProviderIssuer (Entra tenant allow list), ValidateHTTPSOutboundURL, and tests in flow_test.go and oidc_test.go.
2. Routes registered: GET /api/v1/auth/oidc/callback (stub) and GET /c/{shortName}/oidc/callback (delegates to the stub). No start route exists.
3. Table oidc_providers: tenant_id (null for MSP wide), issuer_url https only, client_id, client_secret_enc, scopes, enabled.
4. TARGET to measure: login round trip p50 and p95 against a fake provider on the test machine, 30 runs.

3. Components and contracts
Console (start button) calls the server start route. Server creates a Transaction (state, nonce, PKCE verifier, provider id, host, scope, optional invite id, 10 minute expiry), sets a binding cookie, and redirects the browser to the provider. The provider returns to the callback. The callback finishes the transaction (host, iss parameter and binding cookie checked), exchanges the code through the safe HTTP client, verifies the ID token, then asks the auth service to log in an existing admin or accept an invite. Trust boundaries: the browser and the provider are untrusted until the token is verified; the discovery document and JWKS are fetched only through the safe client.
Known weakness: BoundTransactionStore is in memory. With 1 server instance per customer this is acceptable, but a restart during a login loses that login, and a cluster of several instances for 1 customer (B-090) would break it. Decision: Phase 1 keeps memory, Phase 2 moves transactions to a database table with a short expiry and single use delete (additive migration, RLS forced).

4. Threat model
1. Login CSRF and state fixation: state bound to a cookie, single use, expiry, host check. 2. Authorization code interception: PKCE S256. 3. ID token replay or substitution: nonce, aud equals client_id, iss equals configured issuer, azp when several audiences, exp and iat with 60 seconds skew, signature through JWKS with key rotation (refetch once on unknown kid, rate limited). 4. Mix up attack: iss parameter check. 5. Account takeover by email: link only on the stable pair issuer plus subject after the first verified link; first link needs an invite or an existing admin with the same verified email and the provider flagged as trusted for that domain; email_verified must be true; never link by email alone across Clients. 6. Cross Client login: a Client provider can sign in only users of that Client; MSP provider only MSP roles. 7. SSRF through issuer or JWKS URL: safe client, https only, private IPs refused except an explicitly allowed host. 8. Open redirect: return path is a fixed internal allow list. 9. Client secret exposure: stored encrypted, never returned by any API. 10. SSO bypassing MFA policy: SSO login counts as 1 factor only if the provider reports amr or acr evidence, otherwise Ruru step up still applies for sensitive actions. 11. Provider downtime lockout: owner keeps a local break glass login (passkey) that SSO settings can not disable. 12. Error leakage: generic messages to the browser, details only in audit.

5. Invariants
I1 A transaction can be finished once only. I2 Every token check in section 4 item 3 has a failing test. I3 No code path creates a session without a verified ID token. I4 No account is linked by email alone. I5 Provider secrets never appear in any response or log. I6 Owner break glass login works with every provider disabled.

6. Failure modes
Provider timeout (10 seconds), bad discovery document, JWKS fetch failure, clock skew, user cancels at the provider, provider returns error: all end on a generic sign in page with a safe message and an audit entry; none creates a session.

7. Options considered
1. Third party library for the whole flow (for example coreos go-oidc plus oauth2): less code to own but our SSRF client, bound transactions and scope rules are already written and tested; use the library only if review finds gaps. 2. Reverse proxy SSO in front of the console: rejected, loses per Client scopes and step up. 3. Hide SSO until later: rejected by Sam, no feature is removed. Chosen: finish the existing building blocks.

8. Calibration and statistics
Login round trip p50 and p95 with a fake provider, 30 runs of 100 logins. Fuzz target on callback parameters, 60 seconds per run in CI, 10 minutes weekly. Negative test count: at least 1 test per threat 1 to 12, listed in a table with the denominator.

9. Test plan
Fake OIDC provider in tests (discovery, JWKS with rotation, token endpoint). Cases: success, wrong nonce, replayed state, expired state, wrong audience, wrong issuer, missing email_verified, tampered signature, unknown kid, wrong Client, wrong host, missing binding cookie, mix up iss. Real PostgreSQL test for session creation and audit. Manual test by Sam with Google Workspace and Entra ID free tenants.

10. Rollout and rollback
Feature stays behind the existing provider enabled flag. No schema change in Phase 1. Phase 2 adds 1 table for transactions. Rollback: disable providers, console falls back to local login.

11. Acceptance criteria
1. Real login works with 2 real providers (Google Workspace, Entra ID). 2. All threat tests pass. 3. Fuzz run clean. 4. Owner break glass proven. 5. CI green. 6. Gemini and Antigravity reviews closed.

12. Review log
Gemini hostile review: not yet. Antigravity: not yet.
