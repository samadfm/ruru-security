//go:build windows

// SPDX-License-Identifier: AGPL-3.0-only
package inventory

import "testing"

// TestWindowsProviderCollectsInstalledSoftware verifies B-002: reading the
// Uninstall registry keys with a bounded MaxSoftwareItems cap MUST NOT discard
// entries when ReadSubKeyNames returns io.EOF (fewer keys than cap).
func TestWindowsProviderCollectsInstalledSoftware(t *testing.T) {
	t.Parallel()

	snap, err := NewOSProvider().CollectSnapshot()
	if err != nil {
		t.Fatalf("CollectSnapshot: %v", err)
	}
	if len(snap.Software) == 0 {
		t.Fatal("expected non-empty Windows installed software list (ReadSubKeyNames io.EOF regression)")
	}
	t.Logf("Collected %d installed Windows software entries (first=%q %q)",
		len(snap.Software), snap.Software[0].Name, snap.Software[0].Version)
}
