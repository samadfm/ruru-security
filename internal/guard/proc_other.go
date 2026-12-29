//go:build !windows

// SPDX-License-Identifier: AGPL-3.0-only
package guard

import (
	"fmt"
	"os"
)

type unsupportedProcessOpener struct{}

// NewOSProcessOpener returns a non-Windows stub.
func NewOSProcessOpener() ProcessOpener { return unsupportedProcessOpener{} }

func (unsupportedProcessOpener) OpenProcess(uint32) (ProcessHandle, error) {
	return nil, ErrUnsupportedPlatform
}

func (unsupportedProcessOpener) HashFileNoReparse(path string) (string, error) {
	f, err := openFileNoReparse(path)
	if err != nil {
		return "", err
	}
	defer func() { _ = f.Close() }()
	sum, _, err := hashReaderSHA256(f)
	return sum, err
}

func openFileNoReparse(path string) (*os.File, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("%w: %s", ErrReparsePointRefused, path)
	}
	if fi.IsDir() {
		return nil, fmt.Errorf("%w: %s is a directory", ErrInvalidQuarantinePath, path)
	}
	return os.Open(path) // #nosec G304 -- path validated as non-symlink regular file above.
}

func ensureQuarantineDirSystemACL(dir string, _ bool) error {
	return os.MkdirAll(dir, 0o700)
}
