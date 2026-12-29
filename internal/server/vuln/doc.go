// SPDX-License-Identifier: AGPL-3.0-only
// Package vuln provides third party application vulnerability management using the OSV database.
// The server downloads the OSV database on a schedule, verifies its hash, and matches installed
// software inventory against known vulnerabilities. No per-device calls to external services.
package vuln
