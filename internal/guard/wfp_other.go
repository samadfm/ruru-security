//go:build !windows

// SPDX-License-Identifier: AGPL-3.0-only
package guard

type unsupportedIsolationBackend struct{}

// NewOSIsolationBackend returns a non-Windows stub.
func NewOSIsolationBackend() IsolationBackend { return unsupportedIsolationBackend{} }

func (unsupportedIsolationBackend) ApplyIsolation(IsolateRequest) ([]uint64, error) {
	return nil, ErrUnsupportedPlatform
}

func (unsupportedIsolationBackend) ClearIsolation() error {
	return ErrUnsupportedPlatform
}

func (unsupportedIsolationBackend) IsIsolated() (bool, error) {
	return false, ErrUnsupportedPlatform
}
