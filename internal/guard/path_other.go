//go:build !windows

// SPDX-License-Identifier: AGPL-3.0-only
package guard

import "errors"

var ErrPathNotAllowed = errors.New("path is not within allowed roots")

// ResolveAndValidatePath is a stub on non-Windows platforms.
func ResolveAndValidatePath(rawPath string) (string, error) {
	return "", ErrPathNotAllowed
}

// SetAllowedRoots is a stub on non-Windows platforms.
func SetAllowedRoots(roots []string) {}

// AddAllowedRoot is a stub on non-Windows platforms.
func AddAllowedRoot(root string) {}
