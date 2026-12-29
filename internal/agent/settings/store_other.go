//go:build !windows

// SPDX-License-Identifier: AGPL-3.0-only
package settings

type unsupportedRegStore struct{}

// NewOSRegStore returns an unsupported-platform RegStore stub on non-Windows OSes.
func NewOSRegStore() RegStore { return unsupportedRegStore{} }

func (unsupportedRegStore) ReadDWORD(string, string) (uint32, bool, error) {
	return 0, false, ErrUnsupportedPlatform
}

func (unsupportedRegStore) WriteDWORD(string, string, uint32) error {
	return ErrUnsupportedPlatform
}

func (unsupportedRegStore) WriteString(string, string, string) error {
	return ErrUnsupportedPlatform
}

func (unsupportedRegStore) DeleteValue(string, string) error {
	return ErrUnsupportedPlatform
}

func (unsupportedRegStore) ReadString(string, string) (string, bool, error) {
	return "", false, ErrUnsupportedPlatform
}

func (unsupportedRegStore) ReadStrings(string) ([]string, error) {
	return nil, ErrUnsupportedPlatform
}
