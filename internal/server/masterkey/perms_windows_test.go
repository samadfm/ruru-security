// SPDX-License-Identifier: AGPL-3.0-only
//go:build windows

package masterkey

import (
	"errors"
	"path/filepath"
	"testing"

	"golang.org/x/sys/windows"
)

func makeWorldReadableForTest(t *testing.T, path string) {
	t.Helper()
	sd, err := windows.SecurityDescriptorFromString("D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FR;;;WD)")
	if err != nil {
		t.Fatalf("parse SDDL: %v", err)
	}
	dacl, _, err := sd.DACL()
	if err != nil || dacl == nil {
		t.Fatalf("extract DACL: %v", err)
	}
	if err := windows.SetNamedSecurityInfo(
		path,
		windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
		nil, nil, dacl, nil,
	); err != nil {
		t.Fatalf("SetNamedSecurityInfo world-readable: %v", err)
	}
}

func applySDDLForTest(t *testing.T, path, sddl string, protect bool) {
	t.Helper()
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		t.Fatalf("parse SDDL %q: %v", sddl, err)
	}
	dacl, _, err := sd.DACL()
	if err != nil || dacl == nil {
		t.Fatalf("extract DACL: %v", err)
	}
	flags := windows.SECURITY_INFORMATION(windows.DACL_SECURITY_INFORMATION)
	if protect {
		flags |= windows.PROTECTED_DACL_SECURITY_INFORMATION
	} else {
		flags |= windows.UNPROTECTED_DACL_SECURITY_INFORMATION
	}
	if err := windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, flags, nil, nil, dacl, nil); err != nil {
		t.Fatalf("SetNamedSecurityInfo(%q): %v", sddl, err)
	}
}

// TestA7MasterKeyRefusesUsersEveryoneAndUnprotectedDACL proves A7:
// masterkey.Load refuses to start if BUILTIN\Users or Everyone can read the
// master key file, OR if the DACL is not marked protected (SE_DACL_PROTECTED).
func TestA7MasterKeyRefusesUsersEveryoneAndUnprotectedDACL(t *testing.T) {
	t.Parallel()

	keyDir := t.TempDir()
	dataDir := t.TempDir()
	keyPath := filepath.Join(keyDir, "master.key")

	if _, err := GenerateAndSave(keyPath, dataDir, false); err != nil {
		t.Fatalf("GenerateAndSave: %v", err)
	}
	// Clean freshly-generated key file with protected DACL loads cleanly.
	k, err := Load(LoadConfig{KeyFilePath: keyPath, DataDir: dataDir})
	if err != nil {
		t.Fatalf("Load protected key: %v", err)
	}
	k.Zero()

	// 1. BUILTIN\Users (BU) read ACE MUST be refused at boot.
	applySDDLForTest(t, keyPath, "D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;OW)(A;;FR;;;BU)", true)
	if _, err := Load(LoadConfig{KeyFilePath: keyPath, DataDir: dataDir}); !errors.Is(err, ErrUnsafeKeyPerms) {
		t.Fatalf("Users-readable key expected ErrUnsafeKeyPerms, got %v", err)
	}

	// 2. Everyone (WD) read ACE MUST be refused at boot.
	applySDDLForTest(t, keyPath, "D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;OW)(A;;FR;;;WD)", true)
	if _, err := Load(LoadConfig{KeyFilePath: keyPath, DataDir: dataDir}); !errors.Is(err, ErrUnsafeKeyPerms) {
		t.Fatalf("Everyone-readable key expected ErrUnsafeKeyPerms, got %v", err)
	}

	// 3. Unprotected DACL (inheritance enabled, no SE_DACL_PROTECTED) MUST be refused at boot.
	applySDDLForTest(t, keyPath, "D:(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;OW)", false)
	if _, err := Load(LoadConfig{KeyFilePath: keyPath, DataDir: dataDir}); !errors.Is(err, ErrUnsafeKeyPerms) {
		t.Fatalf("unprotected DACL key expected ErrUnsafeKeyPerms, got %v", err)
	}
}
