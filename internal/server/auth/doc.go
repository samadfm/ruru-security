// SPDX-License-Identifier: AGPL-3.0-only

// Package auth implements Ruru Server admin authentication, invite-only
// onboarding, passkey-only MFA, server-side sessions, CSRF protection, and
// MSP vs Client route isolation (ADR-032).
//
// Key security invariants:
//   - No public sign up: Owner is created once during setup; every other admin
//     is invited with a single-use 24-hour link whose SHA-256 hash is stored.
//   - Passkeys (WebAuthn) ONLY for every admin role: TOTP and SMS are dropped.
//   - Passwords are optional (passkey-only accounts supported). When set, they
//     must be >= 12 runes, not on the offline breached-password list, and are
//     hashed with Argon2id (64 MiB, 3 iterations, 2 threads).
//   - Server-side sessions store only a SHA-256 hash of a 256-bit random token,
//     carried in a __Host-ruru_session cookie (HttpOnly, Secure, SameSite=Strict,
//     Path=/, no Domain), with 12h absolute / 30m idle limits and session_version
//     binding so any role, MFA, password, or disable change kills sessions at once.
//   - Route guards enforce strict separation between /api/msp/v1 and
//     /api/client/v1 so Client portal users can never invoke MSP routes.
package auth
