// SPDX-License-Identifier: AGPL-3.0-only
//go:build !windows

package guard

import "errors"

// VerifyAuthenticodeSignature is only supported on Windows endpoints.
func VerifyAuthenticodeSignature(_ string) (AuthenticodeInfo, error) {
	return AuthenticodeInfo{}, errors.New("guard: Authenticode verification requires Windows")
}
