// SPDX-License-Identifier: AGPL-3.0-only

// Package sync implements Server-side live agent sync hardening (T-056):
//   - mTLS client certificate extraction binding both tenant_id and device_id
//     from verified X.509 certificates rather than untrusted request payloads.
//   - In-memory heartbeat state with batched database flushes every 5 minutes
//     and +/- 20 percent cryptographic jitter to prevent thundering herds.
//   - Per-certificate HTTP/2 concurrent stream limits and frame rate limits.
//   - Tenant-scoped live event fan-out with database-backed authorization
//     checked at subscribe time and re-checked on live delivery.
package sync
