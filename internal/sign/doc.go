// SPDX-License-Identifier: AGPL-3.0-only

// Package sign implements Ruru's detached Ed25519 signed envelopes, domain
// separation prefixes, and offline-root-signed key ring rotation per
// docs/PROTOCOL.md v0.2 sections 2a and 2b.
//
// Security invariant: envelope signatures are always verified over the exact
// raw payload bytes (prefixed with domain_prefix || 0x0A) before any caller
// parses the payload as JSON.
package sign
