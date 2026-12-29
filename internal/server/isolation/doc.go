// SPDX-License-Identifier: AGPL-3.0-only

// Package isolation provides the automated CI cross-tenant isolation test
// suite: 2 independent MSP installations, 4 Clients,
// every admin role tested against every MSP/Client HTTP route, heartbeat store,
// live EventHub stream, mTLS certificate boundary, and PostgreSQL RLS schema.
package isolation
