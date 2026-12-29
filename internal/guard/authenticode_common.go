// SPDX-License-Identifier: AGPL-3.0-only
package guard

import "crypto/x509"

// AuthenticodeInfo is the verified signer identity of a Windows PE binary.
type AuthenticodeInfo struct {
	Valid     bool
	Publisher string
}

func parseX509Minimal(der []byte) (bool, error) {
	c, err := x509.ParseCertificate(der)
	if err != nil {
		return false, err
	}
	return c.IsCA, nil
}
