# Per Client OIDC sign in test plan

Scope: sign in through a Client's configured OIDC provider. Run with one Entra
tenant and one Google Workspace domain, plus a second Client with a different
provider. These cases describe expected results for the existing OIDC flow.

1. **Entra happy path.** Configure the Client provider with its exact issuer,
   client ID, and allowed tenant ID. Accept a valid invitation with a verified
   email and matching `tid`; complete sign in. Confirm the account is bound by
   issuer and subject and receives access only to that Client.
2. **Google Workspace happy path.** Configure the exact issuer and required
   hosted domain. Accept an invitation with `email_verified=true` and matching
   `hd`; confirm sign in and Client scope.
3. **Wrong tenant.** Use a valid Entra token whose `tid` is absent or outside
   `allowed_tenants`. Confirm invite claim and sign in are denied.
4. **Guest user.** Attempt the Entra flow with a B2B guest account in an
   allowed tenant. Confirm the configured guest policy is applied. REVIEW:
   current identity binding checks `tid` and verified invited email but do not
   expose a guest-type claim or an explicit guest policy.
5. **Disabled user.** Disable the IdP account, then attempt a fresh sign in.
   Confirm the IdP refuses authentication and Ruru creates no session. REVIEW:
   Ruru validates the returned ID token and has no documented directory status
   lookup; verify behavior with each provider configuration.
6. **Removed from group.** Remove a user from the group that previously
   authorized Client access and attempt sign in again. Confirm denial and no
   new session. REVIEW: group claims and ongoing group membership are not
   present in the current OIDC identity checks; define the group authorization
   source before treating this as supported.
7. **Role mapping ceiling.** Configure or tamper with a Client provider role
   mapping to `owner`, `msp_admin`, and `msp_tech`, one at a time. Confirm each
   is refused and no account or session is created with that role. REVIEW:
   verify the current invite acceptance path's role assignment and scope guard
   explicitly; this plan does not assume a group-to-role mapper exists.
8. **Token replay.** Complete a sign in, then replay its authorization code
   and callback state. Confirm the replay is rejected and does not create a
   second session.
9. **State mismatch and reuse.** Change the state value, then separately
   submit a previously consumed state. Confirm both callbacks fail without a
   session.
10. **Nonce mismatch.** Return a correctly signed ID token with a different
    nonce. Confirm token verification fails and no session is created.
11. **Clock skew.** Test `exp`, `nbf`, and `iat` at the accepted 60 second
    boundary and just outside it; test an ID token older than 5 minutes.
    Confirm only values within the documented skew and age limits pass.
12. **Logout.** Sign in, log out, and request an authenticated endpoint with
    the old cookie. Confirm the session is invalid and sign in is required.
    REVIEW: verify the configured provider's logout behavior separately; local
    session logout does not establish IdP single logout.

The current verifier requires exact issuer, matching audience, RS256 or ES256,
nonce, and bounded token times. The transaction is single use, bound to one
provider and host, and expires after 5 minutes. Account identity is issuer plus
subject; email is used only for invitation binding. See
`internal/server/oidc` and `internal/server/api` for implementation details.
