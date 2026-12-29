// SPDX-License-Identifier: AGPL-3.0-only

// Package inventory implements the Ruru agent inventory and health collectors
// per docs/DEVICE_MANAGEMENT.md section 4 and ADR-026. It emits full snapshots
// once and minimal deltas thereafter, formatted as Ruru Event Schema records
// and lifecycle-managed via internal/agent/modules.
package inventory
