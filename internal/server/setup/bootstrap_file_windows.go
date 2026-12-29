//go:build windows

// SPDX-License-Identifier: AGPL-3.0-only
package setup

import (
	"fmt"
	"os"
	"path/filepath"

	"golang.org/x/sys/windows"
)

const (
	// restrictedSDDL grants full access strictly to SYSTEM (SY) and built-in
	// Administrators (BA), with inheritance disabled (production Windows service).
	restrictedSDDL = "D:P(A;;FA;;;SY)(A;;FA;;;BA)"
	// unprivilegedSDDL also grants Owner Rights (OW) when run outside an
	// elevated/SYSTEM context (such as unit tests or local dev), still denying
	// every other local user.
	unprivilegedSDDL = "D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;OW)"
)

func writeBootstrapFile(path, content string) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		return err
	}
	sddl := unprivilegedSDDL
	if windows.GetCurrentProcessToken().IsElevated() {
		sddl = restrictedSDDL
	}
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return fmt.Errorf("parse bootstrap ACL: %w", err)
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return fmt.Errorf("extract bootstrap DACL: %w", err)
	}
	if err := windows.SetNamedSecurityInfo(
		path,
		windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
		nil, nil, dacl, nil,
	); err != nil && err != windows.ERROR_ACCESS_DENIED {
		return fmt.Errorf("set bootstrap file DACL: %w", err)
	}
	return nil
}
