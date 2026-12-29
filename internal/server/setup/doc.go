// SPDX-License-Identifier: AGPL-3.0-only

// Package setup enforces one-time first-boot installation bootstrap security
// mitigating ScreenConnect CVE-2024-1709 style setup wizard takeover:
//   - Generates a 128-bit single-use bootstrap code on first start only,
//     prints it once to the local operator log, and keeps only its SHA-256 hash.
//   - Rate limits failed bootstrap attempts and uses constant-time comparison.
//   - Serializes setup completion so concurrent callers cannot race it.
//   - Permanently removes the setup HTTP handler and zeroes the hash once
//     setup completes (all future setup requests receive 410 Gone).
//   - Paired with PostgreSQL migration 0003_setup_done_lock.sql whose trigger
//     forbids flipping installation.setup_done back to false or deleting the row.
package setup
