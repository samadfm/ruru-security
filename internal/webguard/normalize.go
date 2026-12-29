// SPDX-License-Identifier: AGPL-3.0-only

package webguard

import (
	"errors"
	"fmt"
	"net"
	"strings"
)

// ErrInvalidName indicates that a name is not a valid domain name for webguard.
var ErrInvalidName = errors.New("invalid domain name")

// Normalize converts an ASCII domain name to its canonical lower case form.
// Non-ASCII names are rejected because IDNA support is not available in the module.
func Normalize(name string) (string, error) {
	if name == "" {
		return "", fmt.Errorf("%w: domain name is empty", ErrInvalidName)
	}
	name = strings.TrimSuffix(name, ".")
	if name == "" {
		return "", fmt.Errorf("%w: domain name is empty", ErrInvalidName)
	}
	for _, r := range name {
		if r > 127 {
			return "", fmt.Errorf("%w: non-ASCII domain names are not supported", ErrInvalidName)
		}
	}
	name = strings.ToLower(name)
	if len(name) > 253 {
		return "", fmt.Errorf("%w: domain name exceeds 253 bytes", ErrInvalidName)
	}
	if net.ParseIP(name) != nil {
		return "", fmt.Errorf("%w: IP literals are not domain names", ErrInvalidName)
	}
	labels := strings.Split(name, ".")
	for _, label := range labels {
		if label == "" {
			return "", fmt.Errorf("%w: domain name contains an empty label", ErrInvalidName)
		}
		if len(label) > 63 {
			return "", fmt.Errorf("%w: domain label exceeds 63 bytes", ErrInvalidName)
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return "", fmt.Errorf("%w: domain label starts or ends with a hyphen", ErrInvalidName)
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' && c != '_' {
				return "", fmt.Errorf("%w: domain contains an invalid character", ErrInvalidName)
			}
		}
	}
	return name, nil
}
