// SPDX-License-Identifier: AGPL-3.0-only

// Package settings implements the Ruru desired-state settings engine and drift
// repair module per docs/DEVICE_MANAGEMENT.md section 3, ADR-027, and ADR-029.
//
// Security invariants (ADR-029):
//   - Hardcoded weakening floor refuses disabling Defender real-time protection,
//     adding drive-root exclusions, enabling SMBv1, or disabling UAC unless
//     backed by an agent-verified 2-admin approval with a bounded expiry
//     (default 24h) that automatically reverts when expired.
//   - All writes use native Windows Registry APIs only (never reg.exe or
//     PowerShell) and refuse to follow registry symbolic links.
//   - USB blocking uses DeviceInstall\Restrictions removable/WPD class GUIDs,
//     never disabling USBSTOR.
//   - Tamper Protection is read and reported only; the engine never attempts to
//     toggle it.
package settings
