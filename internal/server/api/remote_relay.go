// SPDX-License-Identifier: AGPL-3.0-only
package api

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"unicode"

	serverauth "github.com/ruru-security/ruru/internal/server/auth"
)

// ValidateRemoteRelayHost validates a self-hosted RustDesk relay host or host:port.
// Rejects schemes, paths, whitespace, quotes, and control characters so the value
// is safe to embed in signed policy and RustDesk client config.
func ValidateRemoteRelayHost(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" || len(s) > 253 {
		return "", errors.New("relay_host must be between 1 and 253 characters")
	}
	if strings.Contains(s, "://") || strings.ContainsAny(s, "/\\?#@'\"` \t\r\n") {
		return "", errors.New("relay_host must be a hostname or IP address without a scheme or path")
	}
	for _, r := range s {
		if unicode.IsControl(r) || r > 0x7e {
			return "", errors.New("relay_host must contain only ASCII hostname characters")
		}
	}
	host := s
	if strings.HasPrefix(s, "[") {
		// Bracketed IPv6 literal with optional :port.
		end := strings.IndexByte(s, ']')
		if end <= 1 {
			return "", errors.New("relay_host has invalid IPv6 syntax")
		}
		ipPart := s[1:end]
		if _, err := netip.ParseAddr(ipPart); err != nil {
			return "", errors.New("relay_host has invalid IPv6 address")
		}
		rest := s[end+1:]
		if rest != "" {
			if !strings.HasPrefix(rest, ":") {
				return "", errors.New("relay_host has invalid port syntax")
			}
			p, err := strconv.Atoi(rest[1:])
			if err != nil || p < 1 || p > 65535 {
				return "", errors.New("relay_host port must be between 1 and 65535")
			}
		}
		return strings.ToLower(s), nil
	}
	if strings.Count(s, ":") == 1 {
		idx := strings.LastIndexByte(s, ':')
		host = s[:idx]
		portStr := s[idx+1:]
		p, err := strconv.Atoi(portStr)
		if err != nil || p < 1 || p > 65535 {
			return "", errors.New("relay_host port must be between 1 and 65535")
		}
	} else if strings.Count(s, ":") > 1 {
		if _, err := netip.ParseAddr(s); err != nil {
			return "", errors.New("relay_host has invalid IPv6 address")
		}
		return strings.ToLower(s), nil
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		if ip.IsUnspecified() || ip.IsMulticast() {
			return "", errors.New("relay_host cannot be an unspecified or multicast address")
		}
		return strings.ToLower(s), nil
	}
	host = strings.ToLower(host)
	if host == "" || strings.HasPrefix(host, ".") || strings.HasSuffix(host, ".") {
		return "", errors.New("relay_host must be a valid hostname")
	}
	for _, label := range strings.Split(host, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return "", errors.New("relay_host must be a valid hostname")
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-') {
				return "", errors.New("relay_host contains invalid characters")
			}
		}
	}
	return strings.ToLower(s), nil
}

// ValidateRemoteRelayPublicKey validates a RustDesk hbbs public key (base64/url-safe key).
func ValidateRemoteRelayPublicKey(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if len(s) < 16 || len(s) > 256 {
		return "", errors.New("relay_public_key must be between 16 and 256 characters")
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		isValid := (c >= 'A' && c <= 'Z') ||
			(c >= 'a' && c <= 'z') ||
			(c >= '0' && c <= '9') ||
			c == '+' || c == '/' || c == '=' || c == '-' || c == '_'
		if !isValid {
			return "", errors.New("relay_public_key must contain only base64 key characters")
		}
	}
	return s, nil
}

func (s *Server) handleGetRemoteRelaySettings(w http.ResponseWriter, r *http.Request) {
	clientID := strings.TrimSpace(r.PathValue("clientID"))
	if _, err := s.deps.Store.GetClient(r.Context(), clientID); err != nil {
		writeError(w, http.StatusNotFound, "client not found")
		return
	}
	cfg, err := s.deps.Store.GetRemoteRelaySettings(r.Context(), clientID)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			writeJSON(w, http.StatusOK, RemoteRelaySettings{
				TenantID:   clientID,
				Configured: false,
			})
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to load remote relay settings")
		return
	}
	cfg.Configured = strings.TrimSpace(cfg.RelayHost) != "" && strings.TrimSpace(cfg.RelayPublicKey) != ""
	writeJSON(w, http.StatusOK, cfg)
}

func (s *Server) handleUpsertRemoteRelaySettings(w http.ResponseWriter, r *http.Request) {
	_, adm, ok := serverauth.PrincipalFromContext(r.Context())
	if !ok || adm == nil {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	// Strictly Owner or MSP Admin only.
	if adm.Role != serverauth.RoleOwner && adm.Role != serverauth.RoleMSPAdmin {
		writeError(w, http.StatusForbidden, "only an Owner or MSP admin can configure remote relay settings")
		return
	}

	clientID := strings.TrimSpace(r.PathValue("clientID"))
	if _, err := s.deps.Store.GetClient(r.Context(), clientID); err != nil {
		writeError(w, http.StatusNotFound, "client not found")
		return
	}

	var body struct {
		RelayHost      string                        `json:"relay_host"`
		RelayPublicKey string                        `json:"relay_public_key"`
		StepUp         *serverauth.ActionStepUpProof `json:"stepup,omitempty"`
	}
	if err := decodeJSONStrict(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid remote relay payload")
		return
	}

	relayHost, err := ValidateRemoteRelayHost(body.RelayHost)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	relayKey, err := ValidateRemoteRelayPublicKey(body.RelayPublicKey)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	keySum := sha256.Sum256([]byte(relayKey))
	target := stepUpRemoteRelayUpdateV1{
		ClientID:             clientID,
		RelayHost:            relayHost,
		RelayPublicKeySHA256: hex.EncodeToString(keySum[:]),
	}
	if !s.requireActionStepUp(w, r, StepUpActionRemoteRelayUpdate, target, body.StepUp) {
		return
	}
	clientID = target.ClientID
	relayHost = target.RelayHost

	saved, err := s.deps.Store.UpsertRemoteRelaySettings(r.Context(), RemoteRelaySettings{
		TenantID:       clientID,
		RelayHost:      relayHost,
		RelayPublicKey: relayKey,
		Configured:     true,
		UpdatedBy:      adm.ID,
		UpdatedAt:      s.nowUTC(),
	})
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			writeError(w, http.StatusNotFound, "client not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to save remote relay settings")
		return
	}
	saved.Configured = true

	_ = s.deps.Store.AppendAudit(r.Context(), AuditEntry{
		ClientID: clientID,
		Actor:    adm.ID,
		Action:   "remote.relay.updated",
		Target:   clientID,
		Details: map[string]string{
			"relay_host": relayHost,
			"source_ip":  s.clientIPForAudit(r),
		},
	})

	writeJSON(w, http.StatusOK, saved)
}
