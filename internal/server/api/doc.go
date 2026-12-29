// SPDX-License-Identifier: AGPL-3.0-only

// Package api implements the Ruru Server REST API v1 served on the console port
// (9443) under /api/v1/ (T-085, ADR-034 Milestone M1).
//
// Port separation (ADR-030):
//   - Port 9443 serves /api/v1/* (this package) and the Svelte web console.
//   - Port 8443 serves /agent/v1/* exclusively (T-086 agent mTLS gateway).
package api
