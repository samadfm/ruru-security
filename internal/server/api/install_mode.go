// SPDX-License-Identifier: AGPL-3.0-only
package api

import (
	"fmt"
	"net/http"
	"strings"
)

// ADR-048 installation modes. Read strictly from startup configuration
// (RURU_INSTALL_MODE / server.env), never from the database and never mutable
// at runtime.
const (
	InstallModeSingleCompany = "single_company"
	InstallModeProvider      = "provider"

	// ErrCodeProviderModeRequired is the stable error code returned with HTTP
	// 403 when a provider-only route is called in single_company mode.
	ErrCodeProviderModeRequired = "PROVIDER_MODE_REQUIRED"
)

// ParseInstallMode validates and normalizes raw into InstallModeSingleCompany
// (default when empty) or InstallModeProvider. Any other value is rejected
// with a clear error.
func ParseInstallMode(raw string) (string, error) {
	v := strings.ToLower(strings.TrimSpace(raw))
	switch v {
	case "", InstallModeSingleCompany:
		return InstallModeSingleCompany, nil
	case InstallModeProvider:
		return InstallModeProvider, nil
	default:
		return "", fmt.Errorf("invalid RURU_INSTALL_MODE %q (want %q or %q)", raw, InstallModeSingleCompany, InstallModeProvider)
	}
}

// InstallMode returns the immutable startup installation mode ("single_company" or "provider").
func (s *Server) InstallMode() string {
	if s.deps.InstallMode == "" {
		return InstallModeSingleCompany
	}
	return s.deps.InstallMode
}

// withProviderOnly refuses provider-only routes (multi-client creation, MSP
// overview/notes/branding/usage, Home edition, kids profiles) with 403 and
// stable error code PROVIDER_MODE_REQUIRED when install_mode is single_company.
func (s *Server) withProviderOnly(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s.InstallMode() != InstallModeProvider {
			writeErrorCode(w, http.StatusForbidden, ErrCodeProviderModeRequired, "this feature is only available in provider mode")
			return
		}
		next.ServeHTTP(w, r)
	})
}

func writeErrorCode(w http.ResponseWriter, status int, code, message string) {
	writeJSON(w, status, map[string]string{"error": message, "code": code})
}
