//go:build !windows && !linux && !darwin

// SPDX-License-Identifier: AGPL-3.0-only
package posture

// NewWindowsProbeReader returns a SystemProbeReader whose backends report
// ErrUnsupportedPlatform on non Windows operating systems.
func NewWindowsProbeReader() *SystemProbeReader {
	b := unsupportedBackend{}
	return NewSystemProbeReader(b, b, b)
}

// NewPlatformProbeReader returns the unsupported probe reader on other platforms.
func NewPlatformProbeReader() ProbeReader { return NewWindowsProbeReader() }

type unsupportedBackend struct{}

func (unsupportedBackend) ReadValue(string, string) (any, error) {
	return nil, ErrUnsupportedPlatform
}

func (unsupportedBackend) QueryRows(string, string, []string) ([]map[string]any, error) {
	return nil, ErrUnsupportedPlatform
}

func (unsupportedBackend) SystemDriveEncryption() (string, error) {
	return "", ErrUnsupportedPlatform
}

func (unsupportedBackend) InteractiveUserIsAdmin() (bool, error) {
	return false, ErrUnsupportedPlatform
}
