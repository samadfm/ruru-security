// SPDX-License-Identifier: AGPL-3.0-only
package main

import (
	"errors"
	"net/url"
	"strings"

	"github.com/ruru-security/ruru/internal/signedcmd"
)

// trustComplete reports whether everything signed commands need is pinned. The
// caller holds a.mu.
func (a *ownerKeyApprover) trustComplete() bool {
	return len(a.id.RootAuthenticators) > 0 && a.id.InstallationID != "" && len(a.id.AllowedOrigins) > 0
}

// sameOwnerRoots reports whether two root lists hold exactly the same keys.
func sameOwnerRoots(a, b []signedcmd.RootAuthenticator) bool {
	if len(a) != len(b) {
		return false
	}
	m := make(map[string]string, len(a))
	for _, r := range a {
		m[r.KeyID] = r.PublicKeySPKI
	}
	for _, r := range b {
		if spki, ok := m[r.KeyID]; !ok || spki != r.PublicKeySPKI {
			return false
		}
	}
	return true
}

// cleanOwnerOrigins accepts only plain http or https origins (scheme, host and
// optional port, no path) and at most 8 of them.
func cleanOwnerOrigins(in []string) ([]string, error) {
	if len(in) == 0 || len(in) > 8 {
		return nil, errors.New("the server did not send valid console origins")
	}
	out := make([]string, 0, len(in))
	for _, o := range in {
		o = strings.TrimSpace(o)
		u, err := url.Parse(o)
		if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || u.Path != "" || u.RawQuery != "" || u.Fragment != "" || u.User != nil {
			return nil, errors.New("the server sent an invalid console origin")
		}
		out = append(out, o)
	}
	return out, nil
}
