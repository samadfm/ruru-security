// SPDX-License-Identifier: AGPL-3.0-only

// Package mail implements installation-level outbound SMTP with mandatory TLS
// (STARTTLS or implicit TLS, never plaintext fallback), strict CRLF header
// sanitization, provider presets, test delivery, and
// auto-escaped weekly/monthly Client security report rendering (ADR-034).
package mail
