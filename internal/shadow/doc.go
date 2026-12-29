// SPDX-License-Identifier: AGPL-3.0-only
package shadow

// Package shadow manages Windows Volume Shadow Copy Service (VSS) operations
// for ransomware file restore. It creates and manages shadow copy schedules on
// protected drives, enumerates shadow copies, and restores files on a best
// effort basis. The UI must clearly state this is best effort from shadow
// copies, not a full rollback.
