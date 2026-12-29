// SPDX-License-Identifier: AGPL-3.0-only
package api

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/ruru-security/ruru/internal/server/auth"
)

// MaxServerPublicNames caps total configured public/extra names (B-052 section 2.2).
const MaxServerPublicNames = 16

// MaxPolicyServerAddresses caps the ordered address list pushed to agents (B-052 section 2.4).
const MaxPolicyServerAddresses = 8

// ErrBareIPConfirmationRequired is returned when saving a bare public IP without
// explicit owner confirmation (B-052 R2.4).
var ErrBareIPConfirmationRequired = errors.New("bare public IP requires explicit confirmation")

// ServerAddressSettings represents the B-052 Server addresses configuration.
type ServerAddressSettings struct {
	PublicName           string   `json:"public_name"`
	PublicAgentPort      int      `json:"public_agent_port"`
	ExtraNames           []string `json:"extra_names"`
	DetectedLANAddresses []string `json:"detected_lan_addresses,omitempty"`
	EffectiveAddresses   []string `json:"effective_addresses,omitempty"`
}

// ValidateServerAddressSettings validates public name, port, and extra names
// (no wildcards, max 16 names, bare public IP requires confirmBareIP), returning
// the normalized settings and ordered https://host:port URLs (public first,
// capped at 8).
func ValidateServerAddressSettings(in ServerAddressSettings, detectedLAN []string, confirmBareIP bool) (ServerAddressSettings, []string, error) {
	port := in.PublicAgentPort
	if port == 0 {
		port = 8443
	}
	if port < 1 || port > 65535 {
		return ServerAddressSettings{}, nil, errors.New("public_agent_port must be between 1 and 65535")
	}

	pub := strings.ToLower(strings.TrimSpace(in.PublicName))
	if pub != "" {
		if err := validatePublicHostToken(pub); err != nil {
			return ServerAddressSettings{}, nil, fmt.Errorf("invalid public_name: %w", err)
		}
		if addr, err := netip.ParseAddr(pub); err == nil {
			un := addr.Unmap()
			if !un.IsPrivate() && !un.IsLoopback() && !confirmBareIP {
				return ServerAddressSettings{}, nil, ErrBareIPConfirmationRequired
			}
		}
	}

	seen := map[string]bool{}
	if pub != "" {
		seen[pub] = true
	}
	var extras []string
	for _, raw := range in.ExtraNames {
		h := strings.ToLower(strings.TrimSpace(raw))
		if h == "" || seen[h] {
			continue
		}
		if err := validatePublicHostToken(h); err != nil {
			return ServerAddressSettings{}, nil, fmt.Errorf("invalid extra name %q: %w", raw, err)
		}
		seen[h] = true
		extras = append(extras, h)
	}
	if len(seen) > MaxServerPublicNames {
		return ServerAddressSettings{}, nil, fmt.Errorf("at most %d public/extra names are allowed", MaxServerPublicNames)
	}

	var urls []string
	addURL := func(host string, p int) {
		if len(urls) >= MaxPolicyServerAddresses {
			return
		}
		u := "https://" + net.JoinHostPort(host, strconv.Itoa(p))
		for _, existing := range urls {
			if strings.EqualFold(existing, u) {
				return
			}
		}
		urls = append(urls, u)
	}
	if pub != "" {
		addURL(pub, port)
	}
	for _, ex := range extras {
		addURL(ex, port)
	}
	for _, lan := range detectedLAN {
		if len(urls) >= MaxPolicyServerAddresses {
			break
		}
		s := strings.TrimSpace(lan)
		if s == "" {
			continue
		}
		dup := false
		for _, existing := range urls {
			if strings.EqualFold(existing, s) {
				dup = true
				break
			}
		}
		if !dup {
			urls = append(urls, s)
		}
	}

	out := ServerAddressSettings{
		PublicName:           pub,
		PublicAgentPort:      port,
		ExtraNames:           extras,
		DetectedLANAddresses: detectedLAN,
		EffectiveAddresses:   urls,
	}
	return out, urls, nil
}

func validatePublicHostToken(h string) error {
	if h == "" || len(h) > 253 {
		return errors.New("host length out of bounds")
	}
	if strings.ContainsAny(h, "* /\\:@?\r\n\t") {
		return errors.New("wildcards, schemes, ports, and whitespace are not allowed")
	}
	if _, err := netip.ParseAddr(h); err == nil {
		return nil
	}
	if strings.HasPrefix(h, ".") || strings.HasSuffix(h, ".") {
		return errors.New("host cannot start or end with a dot")
	}
	for _, lbl := range strings.Split(h, ".") {
		if len(lbl) == 0 || len(lbl) > 63 || lbl[0] == '-' || lbl[len(lbl)-1] == '-' {
			return errors.New("invalid DNS label")
		}
		for i := 0; i < len(lbl); i++ {
			c := lbl[i]
			if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-') {
				return errors.New("invalid character in hostname")
			}
		}
	}
	return nil
}

// ServerAddressProbeResult is 1 result from POST /api/v1/settings/server-addresses/test (B-052 R2.2).
type ServerAddressProbeResult struct {
	Address        string `json:"address"`
	Reachable      bool   `json:"reachable"`
	RuruCAVerified bool   `json:"ruru_ca_verified"`
	LatencyMS      int64  `json:"latency_ms"`
	Advice         string `json:"advice"`
}

func (s *Server) defaultAgentPortInt() int {
	if p, err := strconv.Atoi(strings.TrimSpace(s.deps.DefaultAgentPort)); err == nil && p >= 1 && p <= 65535 {
		return p
	}
	return 8443
}

func (s *Server) deriveServerAddressSettings(stored []string) ServerAddressSettings {
	lanSet := make(map[string]bool, len(s.deps.DetectedAgentAddresses))
	for _, a := range s.deps.DetectedAgentAddresses {
		lanSet[strings.ToLower(strings.TrimSpace(a))] = true
	}

	var pub string
	port := s.defaultAgentPortInt()
	var extras []string
	for _, raw := range stored {
		u, err := url.Parse(strings.TrimSpace(raw))
		if err != nil || u.Scheme != "https" || u.Hostname() == "" {
			continue
		}
		if lanSet[strings.ToLower(strings.TrimSpace(raw))] {
			continue
		}
		host := strings.ToLower(u.Hostname())
		p := port
		if ps := u.Port(); ps != "" {
			if n, err := strconv.Atoi(ps); err == nil && n >= 1 && n <= 65535 {
				p = n
			}
		}
		if pub == "" {
			pub = host
			port = p
		} else if host != pub {
			extras = append(extras, host)
		}
	}

	effective := make([]string, 0, MaxPolicyServerAddresses)
	seen := make(map[string]bool, MaxPolicyServerAddresses)
	addList := func(list []string) {
		for _, a := range list {
			if len(effective) >= MaxPolicyServerAddresses {
				return
			}
			v := strings.TrimSpace(a)
			if v == "" {
				continue
			}
			k := strings.ToLower(v)
			if seen[k] {
				continue
			}
			seen[k] = true
			effective = append(effective, v)
		}
	}
	addList(stored)
	addList(s.deps.DetectedAgentAddresses)

	return ServerAddressSettings{
		PublicName:           pub,
		PublicAgentPort:      port,
		ExtraNames:           extras,
		DetectedLANAddresses: append([]string(nil), s.deps.DetectedAgentAddresses...),
		EffectiveAddresses:   effective,
	}
}

func (s *Server) handleGetServerAddresses(w http.ResponseWriter, r *http.Request) {
	_, stored, _, _, err := s.deps.Store.GetInstallationMeta(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "could not load server addresses")
		return
	}
	writeJSON(w, http.StatusOK, s.deriveServerAddressSettings(stored))
}

func (s *Server) handleSaveServerAddresses(w http.ResponseWriter, r *http.Request) {
	_, adm, ok := auth.PrincipalFromContext(r.Context())
	if !ok || adm == nil {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	if adm.Role != auth.RoleOwner {
		writeError(w, http.StatusForbidden, "only the owner can update server addresses")
		return
	}
	var req struct {
		PublicName      string                  `json:"public_name"`
		PublicAgentPort int                     `json:"public_agent_port"`
		ExtraNames      []string                `json:"extra_names"`
		ConfirmBareIP   bool                    `json:"confirm_bare_ip"`
		StepUp          *auth.ActionStepUpProof `json:"stepup"`
	}
	if err := decodeJSONStrict(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	in := ServerAddressSettings{
		PublicName:      req.PublicName,
		PublicAgentPort: req.PublicAgentPort,
		ExtraNames:      req.ExtraNames,
	}
	norm, urls, err := ValidateServerAddressSettings(in, s.deps.DetectedAgentAddresses, req.ConfirmBareIP)
	if err != nil {
		if errors.Is(err, ErrBareIPConfirmationRequired) {
			writeJSON(w, http.StatusBadRequest, map[string]any{
				"error":                  err.Error(),
				"bare_ip_confirm_needed": true,
			})
			return
		}
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	target := stepUpServerAddressesV1{
		PublicName:      norm.PublicName,
		PublicAgentPort: norm.PublicAgentPort,
		ExtraNames:      normalizeSortedStrings(norm.ExtraNames),
		ConfirmBareIP:   req.ConfirmBareIP,
	}
	if !s.requireActionStepUp(w, r, StepUpActionServerAddresses, target, req.StepUp) {
		return
	}

	installName, _, _, _, err := s.deps.Store.GetInstallationMeta(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "could not load installation metadata")
		return
	}
	if err := s.deps.Store.SetInstallationMeta(r.Context(), installName, urls, "", ""); err != nil {
		writeError(w, http.StatusInternalServerError, "could not save server addresses")
		return
	}

	if s.deps.OnServerAddressesChanged != nil {
		var dnsNames []string
		if norm.PublicName != "" {
			if _, err := netip.ParseAddr(norm.PublicName); err != nil {
				dnsNames = append(dnsNames, norm.PublicName)
			}
		}
		for _, ex := range norm.ExtraNames {
			if _, err := netip.ParseAddr(ex); err != nil {
				dnsNames = append(dnsNames, ex)
			}
		}
		if err := s.deps.OnServerAddressesChanged(r.Context(), dnsNames); err != nil {
			writeError(w, http.StatusInternalServerError, "saved addresses, but failed to reissue agent certificate")
			return
		}
	}

	auditTarget := norm.PublicName
	if auditTarget == "" {
		auditTarget = "lan-only"
	}
	_ = s.deps.Store.AppendAudit(r.Context(), AuditEntry{
		Actor:  adm.Email,
		Action: "server_addresses.update",
		Target: auditTarget,
		Details: map[string]string{
			"public_agent_port": strconv.Itoa(norm.PublicAgentPort),
			"address_count":     strconv.Itoa(len(urls)),
		},
		At: time.Now().UTC(),
	})

	writeJSON(w, http.StatusOK, norm)
}

func (s *Server) handleTestServerAddresses(w http.ResponseWriter, r *http.Request) {
	// B-052 R2.2: never accept free-form URLs from the request body; test ONLY
	// the saved, validated addresses of this installation.
	_, stored, _, _, err := s.deps.Store.GetInstallationMeta(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "could not load saved server addresses")
		return
	}
	settings := s.deriveServerAddressSettings(stored)
	results := make([]ServerAddressProbeResult, 0, len(settings.EffectiveAddresses))
	for _, rawAddr := range settings.EffectiveAddresses {
		results = append(results, s.probeRuruServerAddress(r.Context(), rawAddr))
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"results": results,
	})
}

func (s *Server) probeRuruServerAddress(ctx context.Context, rawAddr string) ServerAddressProbeResult {
	res := ServerAddressProbeResult{Address: rawAddr}
	u, err := url.Parse(strings.TrimSpace(rawAddr))
	if err != nil || u.Scheme != "https" || u.Hostname() == "" {
		res.Advice = "Invalid address format."
		return res
	}
	port := u.Port()
	if port == "" {
		port = "8443"
	}
	hostPort := net.JoinHostPort(u.Hostname(), port)
	if s.deps.CA == nil || s.deps.CA.Cert == nil {
		res.Advice = "Server CA is not loaded."
		return res
	}
	expectedPin := s.deps.CA.Pin()
	caCert := s.deps.CA.Cert

	tlsConf := &tls.Config{
		MinVersion: tls.VersionTLS13,
		ServerName: u.Hostname(),
		// #nosec G402 -- verified strictly against the pinned Ruru installation CA in VerifyConnection,
		// which also runs on resumed sessions (unlike VerifyPeerCertificate).
		InsecureSkipVerify: true,
		VerifyConnection: func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 {
				return errors.New("no peer certificate")
			}
			leaf := cs.PeerCertificates[0]
			// Check the pinned CA signed this leaf and it is valid for serverAuth.
			if sha256.Sum256(caCert.RawSubjectPublicKeyInfo) != expectedPin {
				return errors.New("CA pin mismatch")
			}
			roots := x509.NewCertPool()
			roots.AddCert(caCert)
			if _, err := leaf.Verify(x509.VerifyOptions{
				Roots:       roots,
				CurrentTime: time.Now(),
				KeyUsages:   []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
			}); err != nil {
				return fmt.Errorf("not signed by this Ruru installation CA: %w", err)
			}
			return nil
		},
	}

	probeCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	start := time.Now()
	dialer := &tls.Dialer{
		NetDialer: &net.Dialer{Timeout: 3 * time.Second},
		Config:    tlsConf,
	}
	conn, err := dialer.DialContext(probeCtx, "tcp", hostPort)
	res.LatencyMS = time.Since(start).Milliseconds()
	if err != nil {
		if strings.Contains(err.Error(), "not signed by this Ruru installation CA") ||
			strings.Contains(err.Error(), "installation URI SAN") {
			res.Reachable = true
			res.RuruCAVerified = false
			res.Advice = "Something answered on this port, but it did not present this Ruru Server certificate. Check that any proxy uses TCP passthrough, not HTTPS termination."
			return res
		}
		res.Advice = "Could not reach this address within 3 seconds. Check your router port forward, firewall, or DNS record."
		return res
	}
	_ = conn.Close()
	res.Reachable = true
	res.RuruCAVerified = true
	res.Advice = "Reachable and verified as this Ruru Server."
	return res
}
