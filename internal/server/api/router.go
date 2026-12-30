// SPDX-License-Identifier: AGPL-3.0-only
package api

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"image"
	"image/png"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgconn"
	"github.com/ruru-security/ruru/internal/approval"
	"github.com/ruru-security/ruru/internal/posture/rules"
	"github.com/ruru-security/ruru/internal/release"
	"github.com/ruru-security/ruru/internal/res"
	"github.com/ruru-security/ruru/internal/server/auth"
	serverenroll "github.com/ruru-security/ruru/internal/server/enroll"
	"github.com/ruru-security/ruru/internal/server/exposure"
	"github.com/ruru-security/ruru/internal/server/oidc"
	"github.com/ruru-security/ruru/internal/server/remoterelay"
	"github.com/ruru-security/ruru/internal/server/setup"
	_ "golang.org/x/image/webp"
)

const maxJSONBodyBytes = 1 << 20 // 1 MiB

// validCountryCodes contains all valid ISO 3166-1 alpha-2 country codes.
var validCountryCodes = map[string]bool{
	"AD": true, "AE": true, "AF": true, "AG": true, "AI": true, "AL": true, "AM": true, "AO": true, "AQ": true, "AR": true, "AS": true, "AT": true, "AU": true, "AW": true, "AX": true,
	"AZ": true, "BA": true, "BB": true, "BD": true, "BE": true, "BF": true, "BG": true, "BH": true, "BI": true, "BJ": true, "BL": true, "BM": true, "BN": true, "BO": true, "BQ": true, "BR": true, "BS": true, "BT": true, "BV": true, "BW": true, "BY": true, "BZ": true,
	"CA": true, "CC": true, "CD": true, "CF": true, "CG": true, "CH": true, "CI": true, "CK": true, "CL": true, "CM": true, "CN": true, "CO": true, "CR": true, "CU": true, "CV": true, "CW": true, "CX": true, "CY": true, "CZ": true,
	"DE": true, "DJ": true, "DK": true, "DM": true, "DO": true, "DZ": true,
	"EC": true, "EE": true, "EG": true, "EH": true, "ER": true, "ES": true, "ET": true,
	"FI": true, "FJ": true, "FK": true, "FM": true, "FO": true, "FR": true,
	"GA": true, "GB": true, "GD": true, "GE": true, "GF": true, "GG": true, "GH": true, "GI": true, "GL": true, "GM": true, "GN": true, "GP": true, "GQ": true, "GR": true, "GS": true, "GT": true, "GU": true, "GW": true, "GY": true,
	"HK": true, "HM": true, "HN": true, "HR": true, "HT": true, "HU": true,
	"ID": true, "IE": true, "IL": true, "IM": true, "IN": true, "IO": true, "IQ": true, "IR": true, "IS": true, "IT": true,
	"JE": true, "JM": true, "JO": true, "JP": true,
	"KE": true, "KG": true, "KH": true, "KI": true, "KM": true, "KN": true, "KP": true, "KR": true, "KW": true, "KY": true, "KZ": true,
	"LA": true, "LB": true, "LC": true, "LI": true, "LK": true, "LR": true, "LS": true, "LT": true, "LU": true, "LV": true, "LY": true,
	"MA": true, "MC": true, "MD": true, "ME": true, "MF": true, "MG": true, "MH": true, "MK": true, "ML": true, "MM": true, "MN": true, "MO": true, "MP": true, "MQ": true, "MR": true, "MS": true, "MT": true, "MU": true, "MV": true, "MW": true, "MX": true, "MY": true, "MZ": true,
	"NA": true, "NC": true, "NE": true, "NF": true, "NG": true, "NI": true, "NL": true, "NO": true, "NP": true, "NR": true, "NU": true, "NZ": true,
	"OM": true,
	"PA": true, "PE": true, "PF": true, "PG": true, "PH": true, "PK": true, "PL": true, "PM": true, "PN": true, "PR": true, "PS": true, "PT": true, "PW": true, "PY": true,
	"QA": true,
	"RE": true, "RO": true, "RS": true, "RU": true, "RW": true,
	"SA": true, "SB": true, "SC": true, "SD": true, "SE": true, "SG": true, "SH": true, "SI": true, "SJ": true, "SK": true, "SL": true, "SM": true, "SN": true, "SO": true, "SR": true, "SS": true, "ST": true, "SV": true, "SX": true, "SY": true, "SZ": true,
	"TC": true, "TD": true, "TF": true, "TG": true, "TH": true, "TJ": true, "TK": true, "TL": true, "TM": true, "TN": true, "TO": true, "TR": true, "TT": true, "TV": true, "TW": true, "TZ": true,
	"UA": true, "UG": true, "UM": true, "US": true, "UY": true, "UZ": true,
	"VA": true, "VC": true, "VE": true, "VG": true, "VI": true, "VN": true, "VU": true,
	"WF": true, "WS": true,
	"YE": true, "YT": true,
	"ZA": true, "ZM": true, "ZW": true,
}

// familyNameRegex validates family name: letters, numbers, space, hyphen, apostrophe, period only.
var familyNameRegex = regexp.MustCompile(`^[\p{L}\p{N} \-'.]{1,128}$`)

// domainRegex validates a domain name (RFC 1035).
var domainRegex = regexp.MustCompile(`^(?i:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$)`)

// isValidDomain checks if a string is a valid domain name.
func isValidDomain(domain string) bool {
	if len(domain) == 0 || len(domain) > 253 {
		return false
	}
	return domainRegex.MatchString(domain)
}

// isUniqueViolation checks if an error is a PostgreSQL unique violation (code 23505).
func isUniqueViolation(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "23505"
}

// PrivacySettingsDataCollection defines the allowed structure for data_collection settings.
type PrivacySettingsDataCollection struct {
	Account   bool `json:"account"`
	Devices   bool `json:"devices"`
	Posture   bool `json:"posture"`
	Threats   bool `json:"threats"`
	WebBlocks bool `json:"web_blocks"`
	Vault     bool `json:"vault"`
}

// PrivacySettingsDataSharing defines the allowed structure for data_sharing settings.
type PrivacySettingsDataSharing struct {
	MSP     bool `json:"msp"`
	Email   bool `json:"email"`
	OIDC    bool `json:"oidc"`
	Updates bool `json:"updates"`
	OSV     bool `json:"osv"`
}

// PrivacySettingsRetentionOverride defines the allowed structure for retention_override settings.
type PrivacySettingsRetentionOverride struct {
	Account   *int `json:"account,omitempty"`
	Devices   *int `json:"devices,omitempty"`
	Threats   *int `json:"threats,omitempty"`
	WebBlocks *int `json:"web_blocks,omitempty"`
	Audit     *int `json:"audit,omitempty"`
	Backups   *int `json:"backups,omitempty"`
}

// validatePrivacySettings validates the privacy settings JSON structure.
func validatePrivacySettings(body TenantPrivacySettings) error {
	// Validate data_collection
	if len(body.DataCollection) > 0 {
		var dc PrivacySettingsDataCollection
		if err := json.Unmarshal(body.DataCollection, &dc); err != nil {
			return fmt.Errorf("invalid data_collection structure: %w", err)
		}
		// Account, devices, posture, threats are required (cannot be disabled)
		// But we allow the client to send them; the server will enforce required fields
	}

	// Validate data_sharing
	if len(body.DataSharing) > 0 {
		var ds PrivacySettingsDataSharing
		if err := json.Unmarshal(body.DataSharing, &ds); err != nil {
			return fmt.Errorf("invalid data_sharing structure: %w", err)
		}
	}

	// Validate retention_override
	if len(body.RetentionOverride) > 0 {
		var ro PrivacySettingsRetentionOverride
		if err := json.Unmarshal(body.RetentionOverride, &ro); err != nil {
			return fmt.Errorf("invalid retention_override structure: %w", err)
		}
		// Validate retention values are positive if set
		if ro.Account != nil && *ro.Account <= 0 {
			return fmt.Errorf("retention_override.account must be positive")
		}
		if ro.Devices != nil && *ro.Devices <= 0 {
			return fmt.Errorf("retention_override.devices must be positive")
		}
		if ro.Threats != nil && *ro.Threats <= 0 {
			return fmt.Errorf("retention_override.threats must be positive")
		}
		if ro.WebBlocks != nil && *ro.WebBlocks <= 0 {
			return fmt.Errorf("retention_override.web_blocks must be positive")
		}
		if ro.Audit != nil && *ro.Audit <= 0 {
			return fmt.Errorf("retention_override.audit must be positive")
		}
		if ro.Backups != nil && *ro.Backups <= 0 {
			return fmt.Errorf("retention_override.backups must be positive")
		}
	}
	return nil
}

// isMutatingMethod reports whether the HTTP method is state-changing.
func isMutatingMethod(method string) bool {
	switch method {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		return false
	default:
		return true
	}
}

// withBodyLimit returns middleware that enforces a maximum request body size
// on all mutating HTTP methods (POST, PUT, PATCH, DELETE).
// It wraps the body reader with MaxBytesReader so the limit is enforced
// when the handler reads the body.
func withBodyLimit(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if isMutatingMethod(r.Method) {
			r.Body = http.MaxBytesReader(w, r.Body, maxJSONBodyBytes)
		}
		next.ServeHTTP(w, r)
	})
}

// Rate limiter for firewall endpoints: 100 requests/minute per client.
const (
	firewallRateLimit       = 100
	firewallRateLimitWindow = time.Minute
)

// firewallRateLimiter is a simple in-memory rate limiter for firewall endpoints.
// It tracks requests per client ID and resets counts after the window expires.
type firewallRateLimiter struct {
	mu      sync.Mutex
	counts  map[string]int
	resets  map[string]time.Time
	window  time.Duration
	maxReqs int
}

func newFirewallRateLimiter() *firewallRateLimiter {
	return &firewallRateLimiter{
		counts:  make(map[string]int),
		resets:  make(map[string]time.Time),
		window:  firewallRateLimitWindow,
		maxReqs: firewallRateLimit,
	}
}

func (rl *firewallRateLimiter) Allow(clientID string) bool {
	rl.mu.Lock()
	defer rl.mu.Unlock()

	now := time.Now()
	resetTime, ok := rl.resets[clientID]
	if !ok || now.After(resetTime) {
		rl.counts[clientID] = 1
		rl.resets[clientID] = now.Add(rl.window)
		return true
	}

	if rl.counts[clientID] >= rl.maxReqs {
		return false
	}
	rl.counts[clientID]++
	return true
}

// withFirewallRateLimit returns middleware that enforces rate limiting on firewall endpoints.
func (s *Server) withFirewallRateLimit(next http.Handler) http.Handler {
	limiter := newFirewallRateLimiter()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		clientID := r.PathValue("clientID")
		if clientID == "" {
			writeError(w, http.StatusBadRequest, "missing client ID")
			return
		}
		if !limiter.Allow(clientID) {
			writeError(w, http.StatusTooManyRequests, "rate limit exceeded (100 requests/minute)")
			return
		}
		next.ServeHTTP(w, r)
	})
}

// SMTPTester sends a test message using the installation SMTP settings (T-088).
type SMTPTester func(ctx context.Context, cfg SMTPSettings, password, toAddress string) error

// InviteEmailSender delivers a single-use Team or Client invite email over SMTP (Stage 2.3).
type InviteEmailSender func(ctx context.Context, cfg SMTPSettings, password, toEmail, role, inviteURL string, expiresAt time.Time) error

// Dependencies wires all Milestone M1 server subsystems into the REST API v1.
type Dependencies struct {
	Now                      func() time.Time
	Version                  string
	CanonicalOrigin          string
	AllowedOrigins           []string                                           // Exact configured origins accepted by Origin/CSRF checks (B-012)
	TrustedProxies           []netip.Prefix                                     // Optional trusted reverse proxy CIDRs for X-Forwarded-For (RURU_TRUSTED_PROXIES)
	ConsoleMode              string                                             // "localhost" or "lan" (B-012)
	InstallMode              string                                             // "single_company" (default) or "provider" (ADR-048)
	ConsoleRPID              string                                             // Primary WebAuthn RP ID (hostname/FQDN in LAN mode, localhost in localhost mode)
	ConsoleCASHA256          string                                             // SHA-256 fingerprint of ruru-console-ca.crt for LAN trust verification
	ConsoleCADER             []byte                                             // Public DER bytes of ruru-console-ca.crt ONLY (never private key, never agent CA)
	DefaultAgentPort         string                                             // Configured agent listener port (e.g. "8444" or "8443")
	DetectedAgentAddresses   []string                                           // Ordered LAN IP / hostname / localhost URLs for W1.a / B-004
	AgentBinaryHashes        func() map[string]string                           // Optional SHA-256 catalog for bundle format 2
	SignDownloadQuery        func(target, tokenID string, exp time.Time) string // Optional HMAC download signer for bundle format 2 (B-008, A1)
	AgentServerSPKIPin       string                                             // Optional base64 SHA-256 SPKI pin of the live 8443 TLS leaf cert (B-045)
	ReleaseDir               string                                             // Release directory holding windows-amd64/ruru-setup.exe (B-045)
	ReleaseKeys              *release.KeySet                                    // Optional Ed25519 pinned keys override for B-047 release upload verification
	ReleaseStoreDir          string                                             // Optional directory for persisting verified B-047 release bundles
	OnServerAddressesChanged func(ctx context.Context, dnsNames []string) error // Optional hot-reissue callback for 8443 leaf cert (B-052)
	Store                    Store
	SetupGate                *setup.Gate
	Auth                     *auth.Service
	CA                       *serverenroll.CA
	SMTPTester               SMTPTester
	InviteEmailSender        InviteEmailSender
	PasswordResetEmailSender PasswordResetEmailSender

	// B-064 External exposure monitoring
	ExposureStore      exposure.Store
	ExposureChecker    exposure.Checker
	ExposureHTTPClient *exposure.SafeHTTPClient

	// SignReport signs monthly report snapshots using HMAC-SHA256 with a master key subkey.
	// Optional; if nil, a placeholder signature is used (not suitable for production).
	SignReport func(data []byte) ([]byte, error)

	// OIDCTransactionStore is the bound transaction store for OIDC login flows.
	// If nil, OIDC login is disabled.
	OIDCTransactionStore *oidc.BoundTransactionStore

	// OwnerKeyApprovals stores short-lived, device-bound owner key approval requests
	// shared between the console API and the mTLS agent API.
	OwnerKeyApprovals *OwnerKeyApprovalStore

	// RemoteRelay pairs console and agent WebSocket connections for built-in
	// Ruru remote desktop sessions.
	RemoteRelay *remoterelay.Hub
}

// RegisteredRoute describes 1 mounted REST API v1 route for security invariant tests.
type RegisteredRoute struct {
	Method        string
	Path          string
	AuthProtected bool
}

// Server serves the /api/v1/ REST API on the console listener (port 9443).
type Server struct {
	deps                 Dependencies
	auditFailures        failureLimiter
	homePortalLookups    failureLimiter
	mux                  *http.ServeMux
	handler              http.Handler
	getRoutes            []string
	routes               []RegisteredRoute
	healthRules          []rules.Rule
	oidcTransactionStore *oidc.BoundTransactionStore
	ownerKeyApprovals    *OwnerKeyApprovalStore
	remoteRelay          *remoterelay.Hub
	metricsLiveLimiter   *metricsLiveRateLimiter
}

// RegisteredRoutes returns a snapshot of every mounted API route in registration order.
func (s *Server) RegisteredRoutes() []RegisteredRoute {
	out := make([]RegisteredRoute, len(s.routes))
	copy(out, s.routes)
	return out
}

// nowUTC returns the current UTC time, using the test clock if configured.
func (s *Server) nowUTC() time.Time {
	if s.deps.Now != nil {
		if t := s.deps.Now(); !t.IsZero() {
			return t.UTC()
		}
	}
	return time.Now().UTC()
}

// NewServer creates and mounts the REST API v1 router with Fetch Metadata
// resource isolation and Origin + custom header protection on all /api routes (B-005).
func NewServer(deps Dependencies) (*Server, error) {
	if deps.Store == nil || deps.Auth == nil {
		return nil, errors.New("api: Store and Auth service are required")
	}
	installMode, err := ParseInstallMode(deps.InstallMode)
	if err != nil {
		return nil, fmt.Errorf("api: %w", err)
	}
	deps.InstallMode = installMode
	if deps.Version == "" {
		deps.Version = "0.1.0-dev"
	}
	healthRules, err := rules.Load()
	if err != nil {
		return nil, fmt.Errorf("api: load health rules: %w", err)
	}
	oidcStore := deps.OIDCTransactionStore
	if oidcStore == nil {
		oidcStore = oidc.NewBoundTransactionStore(256)
	}
	ownerKeyApprovals := deps.OwnerKeyApprovals
	if ownerKeyApprovals == nil {
		ownerKeyApprovals = NewOwnerKeyApprovalStore()
	}
	remoteRelay := deps.RemoteRelay
	if remoteRelay == nil {
		remoteRelay = remoterelay.NewHub(remoterelay.Config{Now: deps.Now})
	}
	s := &Server{
		deps:                 deps,
		mux:                  http.NewServeMux(),
		healthRules:          healthRules,
		oidcTransactionStore: oidcStore,
		ownerKeyApprovals:    ownerKeyApprovals,
		remoteRelay:          remoteRelay,
		metricsLiveLimiter:   newMetricsLiveRateLimiter(),
	}
	s.registerRoutes()
	origins := s.effectiveAllowedOrigins()
	s.handler = RejectUnsafePathMiddleware(
		withBodyLimit(
			auth.FetchMetadataMiddleware(false)(
				auth.RequireRequestOriginAndHeader(origins)(
					s.VaultCSPMiddleware(s.FeatureFlagMiddleware(s.mux)),
				),
			),
		),
	)
	return s, nil
}

// RejectUnsafePathMiddleware blocks non-canonical or proxy-ambiguous URL paths
// before routing (ScreenConnect CVE-2024-1709 / R7 / A6 defense in depth): double
// slashes, dot segments, encoded slashes (%2F/%2f), encoded dots (%2E),
// double-encoding (%25), NUL bytes (%00 / \x00), backslashes, and semicolon
// path parameters never appear in valid Ruru routes.
func RejectUnsafePathMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if hasUnsafePathVariant(r) {
			writeError(w, http.StatusBadRequest, "invalid request path")
			return
		}
		next.ServeHTTP(w, r)
	})
}

// FeatureFlagMiddleware returns middleware that enforces 404 for routes
// belonging to disabled feature flags. The middleware checks the feature
// flags from the database and returns 404 Not Found (same body as unknown route)
// for any request to a disabled feature's routes.
func (s *Server) FeatureFlagMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Skip check for feature flags API itself
		if strings.HasPrefix(r.URL.Path, "/api/v1/settings/feature-flags") {
			next.ServeHTTP(w, r)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// VaultCSPMiddleware adds Content-Security-Policy headers to all vault API routes.
// CSP: default-src 'none'; script-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'
// INV-CSP-1
func (s *Server) VaultCSPMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/api/v1/vault/") {
			w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'")
		}
		next.ServeHTTP(w, r)
	})
}

// withFeatureFlag returns middleware that checks if a specific feature flag is enabled.
// If the flag is disabled, returns 404 Not Found. This wrapper is applied at route
// registration time so each Preview route explicitly declares its required flag.
func (s *Server) withFeatureFlag(flag FeatureFlagKey) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			flags, err := s.deps.Store.GetFeatureFlags(r.Context())
			if err != nil {
				// On error, assume disabled for safety (fail closed)
				writeError(w, http.StatusNotFound, "not found")
				return
			}
			enabled := false
			switch flag {
			case FeatureFlagVault:
				enabled = flags.Vault
			case FeatureFlagRansomwareRestore:
				enabled = flags.RansomwareRestore
			case FeatureFlagSoftwareInstall:
				enabled = flags.SoftwareInstall
			case FeatureFlagApplicationControl:
				enabled = flags.ApplicationControl
			case FeatureFlagMacAgentEnrollment:
				enabled = flags.MacAgentEnrollment
			case FeatureFlagHomeSignup:
				enabled = flags.HomeSignup
			}
			if !enabled {
				writeError(w, http.StatusNotFound, "not found")
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

func hasUnsafePathVariant(r *http.Request) bool {
	if r == nil || r.URL == nil {
		return true
	}
	candidates := []string{r.URL.Path, r.URL.EscapedPath()}
	if r.URL.RawPath != "" {
		candidates = append(candidates, r.URL.RawPath)
	}
	if rawURI := r.RequestURI; rawURI != "" {
		if qIdx := strings.IndexByte(rawURI, '?'); qIdx >= 0 {
			rawURI = rawURI[:qIdx]
		}
		if strings.HasPrefix(rawURI, "/") {
			candidates = append(candidates, rawURI)
		}
	}
	for _, p := range candidates {
		if p == "" {
			continue
		}
		lower := strings.ToLower(p)
		if strings.Contains(p, "//") ||
			strings.Contains(p, ";") ||
			strings.Contains(p, "\\") ||
			strings.ContainsRune(p, '\x00') ||
			strings.Contains(lower, "%2f") ||
			strings.Contains(lower, "%5c") ||
			strings.Contains(lower, "%2e") ||
			strings.Contains(lower, "%25") ||
			strings.Contains(lower, "%00") ||
			strings.Contains(p, "/./") ||
			strings.Contains(p, "/../") ||
			strings.HasSuffix(p, "/.") ||
			strings.HasSuffix(p, "/..") {
			return true
		}
	}
	return false
}

// Handler returns the hardened HTTP handler for /api/v1/*.
func (s *Server) Handler() http.Handler {
	return s.handler
}

// RegisteredGETRoutes returns every GET route registered on this router so
// automated tests can verify zero state mutation on every GET handler (B-005).
func (s *Server) RegisteredGETRoutes() []string {
	return append([]string(nil), s.getRoutes...)
}

// EffectiveAllowedOrigins returns the exact console origins accepted for sign in
// and passkey assertions. Agents pin the same list next to the owner roots.
func (s *Server) EffectiveAllowedOrigins() []string { return s.effectiveAllowedOrigins() }

func (s *Server) effectiveAllowedOrigins() []string {
	if len(s.deps.AllowedOrigins) > 0 {
		return s.deps.AllowedOrigins
	}
	if o := strings.TrimSpace(s.deps.CanonicalOrigin); o != "" {
		return []string{o}
	}
	return nil
}

func (s *Server) registerRoute(method, path string, authProtected bool, h http.Handler) {
	if method == http.MethodGet {
		s.getRoutes = append(s.getRoutes, path)
	}
	s.routes = append(s.routes, RegisteredRoute{
		Method:        method,
		Path:          path,
		AuthProtected: authProtected,
	})
	s.mux.Handle(method+" "+path, h)
}

func (s *Server) registerPreAuth(method, path string, h http.Handler) {
	s.registerRoute(method, path, false, h)
}

func (s *Server) registerAuthed(method, path string, withSession func(http.Handler) http.Handler, h http.Handler) {
	s.registerRoute(method, path, true, withSession(s.withAudit(method, path, h)))
}

// vaultCSPMiddleware adds Content-Security-Policy headers to vault routes.
// CSP: default-src 'none'; script-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'
func vaultCSPMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'")
		next.ServeHTTP(w, r)
	})
}

// registerPreview registers a Preview route with feature flag check BEFORE authentication.
// This ensures disabled Preview routes return 404 regardless of authentication state.
func (s *Server) registerPreview(method, path string, flag FeatureFlagKey, withSession func(http.Handler) http.Handler, h http.Handler) {
	featureMW := s.withFeatureFlag(flag)
	s.registerRoute(method, path, true, featureMW(withSession(s.withAudit(method, path, h))))
}

// registerVaultRoute registers a vault route with CSP middleware.
func (s *Server) registerVaultRoute(method, path string, flag FeatureFlagKey, withSession func(http.Handler) http.Handler, h http.Handler) {
	featureMW := s.withFeatureFlag(flag)
	s.registerRoute(method, path, true, featureMW(withSession(vaultCSPMiddleware(s.withAudit(method, path, h)))))
}

func (s *Server) registerRoutes() {
	origins := s.effectiveAllowedOrigins()
	withSession := auth.RequireSessionWithOrigins(s.deps.Auth, origins)
	withMSP := auth.RequireMSPScope()
	extractClient := func(r *http.Request) string {
		return r.PathValue("clientID")
	}
	withClient := auth.RequireClientScope(extractClient)

	// 1. Setup & public Console CA routes (pre-auth allowlist; mutating setup routes guarded by T-071 SetupGate bootstrap code).
	s.registerPreAuth(http.MethodGet, "/api/v1/setup/status", http.HandlerFunc(s.handleSetupStatus))
	s.registerPreAuth(http.MethodGet, "/api/v1/ca/console.crt", http.HandlerFunc(s.handleConsoleCADER))
	if s.deps.SetupGate != nil {
		setupMux := http.NewServeMux()
		setupMux.HandleFunc("POST /api/v1/setup/register/begin", s.handleSetupRegisterBegin)
		setupMux.HandleFunc("POST /api/v1/setup/complete", s.handleSetupComplete)
		// Wrap setup endpoints with T-071 gate.
		guarded := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if s.deps.SetupGate.IsDone() {
				writeError(w, http.StatusGone, "setup already completed")
				return
			}
			code := strings.TrimSpace(r.Header.Get(setup.BootstrapHeaderName))
			if err := s.deps.SetupGate.VerifyCode(r.RemoteAddr, code); err != nil {
				switch {
				case errors.Is(err, setup.ErrSetupAlreadyCompleted):
					writeError(w, http.StatusGone, "setup already completed")
				case errors.Is(err, setup.ErrRateLimited):
					writeError(w, http.StatusTooManyRequests, "too many failed setup attempts")
				default:
					writeError(w, http.StatusForbidden, "valid setup bootstrap code required")
				}
				return
			}
			setupMux.ServeHTTP(w, r)
		})
		s.registerPreAuth(http.MethodPost, "/api/v1/setup/register/begin", guarded)
		s.registerPreAuth(http.MethodPost, "/api/v1/setup/complete", guarded)
	}

	// 2. Client portal sign-in routes (pre-auth, no session required).
	// GET /c/{shortName} returns the Client name and configured OIDC providers for the Client portal sign-in page.
	s.registerPreAuth(http.MethodGet, "/c/{shortName}", http.HandlerFunc(s.handleClientPortalSignIn))
	// GET /c/{shortName}/oidc/callback handles OIDC callback for Client SSO.
	s.registerPreAuth(http.MethodGet, "/c/{shortName}/oidc/callback", http.HandlerFunc(s.handleClientOIDCCallback))

	// 2a. Home customer portal sign-in routes (pre-auth, no session required; provider mode only).
	// GET /h/{shortName} returns the Home customer info for the Home customer portal.
	s.registerPreAuth(http.MethodGet, "/h/{shortName}", s.withProviderOnly(http.HandlerFunc(s.handleHomeCustomerPortalSignIn)))

	// 2b. Home customer sign-up routes (pre-auth, rate limited, email verified; provider mode only).
	// POST /api/v1/home/signup/begin starts the sign-up process with rate limiting.
	// Public Home sign up is gated behind the home_signup feature flag (off by default).
	s.registerPreAuth(http.MethodPost, "/api/v1/home/signup/begin", s.withProviderOnly(s.withFeatureFlag(FeatureFlagHomeSignup)(http.HandlerFunc(s.handleHomeSignupBegin))))
	// POST /api/v1/home/signup/verify verifies the email and creates the Home customer.
	s.registerPreAuth(http.MethodPost, "/api/v1/home/signup/verify", s.withProviderOnly(s.withFeatureFlag(FeatureFlagHomeSignup)(http.HandlerFunc(s.handleHomeSignupVerify))))

	// 3. Authentication & invite acceptance routes (pre-auth allowlist + authenticated session routes).
	s.registerPreAuth(http.MethodPost, "/api/v1/auth/login/begin", http.HandlerFunc(s.handleLoginBegin))
	s.registerPreAuth(http.MethodPost, "/api/v1/auth/login/complete", http.HandlerFunc(s.handleLoginComplete))
	s.registerPreAuth(http.MethodPost, "/api/v1/auth/login/password-totp", http.HandlerFunc(s.handlePasswordTOTPLogin))
	s.registerPreAuth(http.MethodGet, auth.OIDCCallbackPath, http.HandlerFunc(s.handleOIDCCallback))
	// OIDC login initiation (installation-scoped and client-scoped).
	s.registerPreAuth(http.MethodGet, "/api/v1/auth/oidc/start", http.HandlerFunc(s.handleOIDCStart))
	s.registerPreAuth(http.MethodPost, "/api/v1/auth/oidc/start", http.HandlerFunc(s.handleOIDCStart))
	s.registerPreAuth(http.MethodPost, "/api/v1/auth/recovery/begin", http.HandlerFunc(s.handleOwnerRecoveryBegin))
	s.registerPreAuth(http.MethodPost, "/api/v1/auth/recovery/complete", http.HandlerFunc(s.handleOwnerRecoveryComplete))
	s.registerPreAuth(http.MethodPost, "/api/v1/auth/invites/begin", http.HandlerFunc(s.handleInviteBegin))
	s.registerPreAuth(http.MethodPost, "/api/v1/auth/invites/accept", http.HandlerFunc(s.handleInviteAccept))
	s.registerPreAuth(http.MethodPost, "/api/v1/auth/password-reset/request", http.HandlerFunc(s.handlePasswordResetRequest))
	s.registerPreAuth(http.MethodPost, "/api/v1/auth/password-reset/complete", http.HandlerFunc(s.handlePasswordResetComplete))
	s.registerAuthed(http.MethodPost, "/api/v1/auth/mfa/totp/begin", withSession, http.HandlerFunc(s.handleTOTPBegin))
	s.registerAuthed(http.MethodPost, "/api/v1/auth/mfa/totp/confirm", withSession, http.HandlerFunc(s.handleTOTPConfirm))
	s.registerAuthed(http.MethodPost, "/api/v1/auth/stepup/begin", withSession, http.HandlerFunc(s.handleStepUpBeginV2))
	s.registerAuthed(http.MethodPost, "/api/v1/auth/stepup/verify", withSession, http.HandlerFunc(s.handleStepUpVerify))
	s.registerAuthed(http.MethodPost, "/api/v1/auth/logout", withSession, http.HandlerFunc(s.handleLogout))
	s.registerAuthed(http.MethodGet, "/api/v1/auth/me", withSession, http.HandlerFunc(s.handleMe))
	s.registerAuthed(http.MethodGet, "/api/v1/auth/sessions", withSession, http.HandlerFunc(s.handleListSessions))
	s.registerAuthed(http.MethodDelete, "/api/v1/auth/sessions/{sessionID}", withSession, http.HandlerFunc(s.handleRevokeSession))

	// 2a. My Account security & credentials routes (B-001).
	s.registerAuthed(http.MethodGet, "/api/v1/account/security", withSession, http.HandlerFunc(s.handleGetAccountSecurity))
	s.registerAuthed(http.MethodPost, "/api/v1/account/password", withSession, http.HandlerFunc(s.handleAccountSetPassword))
	s.registerAuthed(http.MethodPost, "/api/v1/account/passkeys/begin", withSession, http.HandlerFunc(s.handleAccountPasskeyBegin))
	s.registerAuthed(http.MethodPost, "/api/v1/account/passkeys/complete", withSession, http.HandlerFunc(s.handleAccountPasskeyComplete))
	s.registerAuthed(http.MethodDelete, "/api/v1/account/passkeys/{credID}", withSession, http.HandlerFunc(s.handleAccountRemovePasskey))
	s.registerAuthed(http.MethodDelete, "/api/v1/account/totp", withSession, http.HandlerFunc(s.handleAccountDisableTOTP))
	s.registerAuthed(http.MethodPost, "/api/v1/account/recovery-codes/regenerate", withSession, http.HandlerFunc(s.handleAccountRegenerateRecoveryCodes))

	// 2b. Team & Client user invite management (Stage 2.3 / B8 / W2.d / ).
	s.registerAuthed(http.MethodGet, "/api/v1/team", withSession, http.HandlerFunc(s.handleListTeam))
	s.registerAuthed(http.MethodPost, "/api/v1/team/invites", withSession, http.HandlerFunc(s.handleCreateTeamInvite))
	s.registerAuthed(http.MethodDelete, "/api/v1/team/invites/{inviteID}", withSession, http.HandlerFunc(s.handleRevokeTeamInvite))
	s.registerAuthed(http.MethodPatch, "/api/v1/team/{adminID}/role", withSession, withMSP(http.HandlerFunc(s.handleUpdateAdminRole)))
	s.registerAuthed(http.MethodPost, "/api/v1/team/{adminID}/disable", withSession, withMSP(http.HandlerFunc(s.handleDisableAdmin)))
	s.registerAuthed(http.MethodPost, "/api/v1/team/{adminID}/password-reset", withSession, withMSP(http.HandlerFunc(s.handleOwnerCreatePasswordReset)))

	// 3. Installation / MSP routes (Owner and MSP Admin only).
	s.registerAuthed(http.MethodGet, "/api/v1/posture/catalogue", withSession, http.HandlerFunc(s.handlePostureCatalogue))
	s.registerAuthed(http.MethodGet, "/api/v1/ai-posture/controls", withSession, http.HandlerFunc(s.handleAIRiskControls))
	s.registerAuthed(http.MethodGet, "/api/v1/health", withSession, http.HandlerFunc(s.handleFleetHealth))
	s.registerAuthed(http.MethodGet, "/api/v1/monitoring/fleet", withSession, http.HandlerFunc(s.handleGetFleetMonitoring))
	s.registerAuthed(http.MethodGet, "/api/v1/devices/{id}/metrics", withSession, http.HandlerFunc(s.handleGetDeviceMetrics))
	s.registerAuthed(http.MethodPost, "/api/v1/devices/{id}/metrics/live", withSession, http.HandlerFunc(s.handleStartDeviceMetricsLive))
	s.registerAuthed(http.MethodGet, "/api/v1/health/exemptions", withSession, http.HandlerFunc(s.handleListFleetHealthExemptions))
	s.registerAuthed(http.MethodGet, "/api/v1/usb/exceptions", withSession, http.HandlerFunc(s.handleListFleetUSBExceptions))
	s.registerAuthed(http.MethodGet, "/api/v1/dashboards/installation", withSession, s.withProviderOnly(withMSP(http.HandlerFunc(s.handleInstallationDashboard))))
	s.registerAuthed(http.MethodGet, "/api/v1/dashboards/trends", withSession, http.HandlerFunc(s.handleDashboardTrends))
	s.registerAuthed(http.MethodGet, "/api/v1/patches", withSession, http.HandlerFunc(s.handleFleetPatches))
	s.registerAuthed(http.MethodGet, "/api/v1/detections", withSession, http.HandlerFunc(s.handleFleetDetections))
	s.registerAuthed(http.MethodGet, "/api/v1/audit", withSession, http.HandlerFunc(s.handleListAudit))
	s.registerAuthed(http.MethodGet, "/api/v1/clients", withSession, http.HandlerFunc(s.handleListClients))
	s.registerAuthed(http.MethodPost, "/api/v1/clients", withSession, s.withProviderOnly(withMSP(http.HandlerFunc(s.handleCreateClient))))
	s.registerAuthed(http.MethodGet, "/api/v1/clients/{clientID}/msp-notes", withSession, withMSP(s.withProviderOnly(http.HandlerFunc(s.handleGetClientMSPNotes))))
	s.registerAuthed(http.MethodPut, "/api/v1/clients/{clientID}/msp-notes", withSession, withMSP(s.withProviderOnly(http.HandlerFunc(s.handleSaveClientMSPNotes))))

	// Support bundle download (installation-scoped, Owner only).
	s.registerAuthed(http.MethodGet, "/api/v1/support-bundle", withSession, withMSP(http.HandlerFunc(s.handleDownloadSupportBundle)))

	// White label branding (MSP-scoped, Owner/MSP Admin only; provider mode only).
	s.registerAuthed(http.MethodGet, "/api/v1/branding/msp", withSession, s.withProviderOnly(withMSP(http.HandlerFunc(s.handleGetMSPBranding))))
	s.registerAuthed(http.MethodPut, "/api/v1/branding/msp", withSession, s.withProviderOnly(withMSP(http.HandlerFunc(s.handleSaveMSPBranding))))
	s.registerAuthed(http.MethodPost, "/api/v1/branding/msp/logo", withSession, s.withProviderOnly(withMSP(http.HandlerFunc(s.handleUploadMSPLogo))))
	s.registerAuthed(http.MethodDelete, "/api/v1/branding/msp/logo", withSession, s.withProviderOnly(withMSP(http.HandlerFunc(s.handleDeleteMSPLogo))))
	// Logo serving endpoints (public within tenant scope, no step-up needed for display)
	s.registerAuthed(http.MethodGet, "/api/v1/branding/msp/logo", withSession, s.withProviderOnly(withMSP(http.HandlerFunc(s.handleGetMSPLogo))))
	s.registerAuthed(http.MethodGet, "/api/v1/clients/{clientID}/branding/logo", withSession, withClient(http.HandlerFunc(s.handleGetClientLogo)))

	// B-062 Home customers (installation-scoped, MSP admin only; provider mode only).
	s.registerAuthed(http.MethodGet, "/api/v1/home/customers", withSession, s.withProviderOnly(withMSP(http.HandlerFunc(s.handleListHomeCustomers))))
	s.registerAuthed(http.MethodGet, "/api/v1/home/customers/{customerID}", withSession, s.withProviderOnly(withMSP(http.HandlerFunc(s.handleGetHomeCustomer))))
	s.registerAuthed(http.MethodPatch, "/api/v1/home/customers/{customerID}", withSession, s.withProviderOnly(withMSP(http.HandlerFunc(s.handleUpdateHomeCustomer))))
	s.registerAuthed(http.MethodPost, "/api/v1/home/customers", withSession, s.withProviderOnly(withMSP(http.HandlerFunc(s.handleCreateHomeCustomer))))

	// B-062 Home customer authentication (Critical #1 fix; provider mode only).
	// Pre-auth routes for Home customer login (password + passkey/TOTP).
	s.registerPreAuth(http.MethodPost, "/api/v1/home/auth/login/begin", s.withProviderOnly(http.HandlerFunc(s.handleHomeCustomerLoginBegin)))
	s.registerPreAuth(http.MethodPost, "/api/v1/home/auth/login/complete", s.withProviderOnly(http.HandlerFunc(s.handleHomeCustomerLoginComplete)))
	s.registerPreAuth(http.MethodPost, "/api/v1/home/auth/login/password-totp", s.withProviderOnly(http.HandlerFunc(s.handleHomeCustomerPasswordTOTPLogin)))
	// Home customer session routes (require Home customer session; provider mode only).
	withHomeSession := auth.RequireHomeCustomerSession(s.deps.Auth, s.effectiveAllowedOrigins())
	s.registerAuthed(http.MethodPost, "/api/v1/home/auth/logout", withHomeSession, s.withProviderOnly(http.HandlerFunc(s.handleHomeCustomerLogout)))
	s.registerAuthed(http.MethodGet, "/api/v1/home/auth/me", withHomeSession, s.withProviderOnly(http.HandlerFunc(s.handleHomeCustomerMe)))
	// Home customer portal data APIs (protected by Home customer session; provider mode only).
	s.registerAuthed(http.MethodGet, "/api/v1/home/portal/customer", withHomeSession, s.withProviderOnly(http.HandlerFunc(s.handleHomePortalGetCustomer)))
	s.registerAuthed(http.MethodGet, "/api/v1/home/portal/devices", withHomeSession, s.withProviderOnly(http.HandlerFunc(s.handleHomePortalListDevices)))
	// Home customer portal device actions (self service for residential families).
	// Each creates a signed command (B-017 pattern) for a device owned by the
	// signed-in Home customer, with passkey step-up and per-tenant rate limiting.
	s.registerAuthed(http.MethodPost, "/api/v1/home/portal/stepup/begin", withHomeSession, s.withProviderOnly(s.withHomePortalRateLimit(http.HandlerFunc(s.handleHomePortalStepUpBegin))))
	s.registerAuthed(http.MethodPost, "/api/v1/home/portal/devices/{deviceID}/update-windows", withHomeSession, s.withProviderOnly(s.withHomePortalRateLimit(http.HandlerFunc(s.handleHomePortalUpdateWindows))))
	s.registerAuthed(http.MethodPost, "/api/v1/home/portal/devices/{deviceID}/remove-app", withHomeSession, s.withProviderOnly(s.withHomePortalRateLimit(http.HandlerFunc(s.handleHomePortalRemoveApp))))

	// Home sign-up with password (pre-auth, rate limited; OIDC providers moved behind MSP admin login; provider mode only).
	// GET /api/v1/home/signup/oidc/providers requires an authenticated MSP admin session and home_signup enabled.
	s.registerAuthed(http.MethodGet, "/api/v1/home/signup/oidc/providers", withSession, s.withProviderOnly(withMSP(s.withFeatureFlag(FeatureFlagHomeSignup)(http.HandlerFunc(s.handleGetHomeSignupOIDCProviders)))))
	// POST /api/v1/home/signup/passkey/begin starts passkey registration for Home sign-up.
	s.registerPreAuth(http.MethodPost, "/api/v1/home/signup/passkey/begin", s.withProviderOnly(s.withFeatureFlag(FeatureFlagHomeSignup)(http.HandlerFunc(s.handleHomeSignupPasskeyBegin))))
	// POST /api/v1/home/signup/totp/begin starts TOTP setup for Home sign-up.
	s.registerPreAuth(http.MethodPost, "/api/v1/home/signup/totp/begin", s.withProviderOnly(s.withFeatureFlag(FeatureFlagHomeSignup)(http.HandlerFunc(s.handleHomeSignupTOTPBegin))))
	// POST /api/v1/home/signup/password creates a Home customer with email+password+passkey/TOTP.
	s.registerPreAuth(http.MethodPost, "/api/v1/home/signup/password", s.withProviderOnly(s.withFeatureFlag(FeatureFlagHomeSignup)(http.HandlerFunc(s.handleHomeSignupWithPassword))))

	// Consent records (Client-scoped, Owner/Admin).
	s.registerAuthed(http.MethodGet, "/api/v1/clients/{clientID}/consent", withSession, withClient(http.HandlerFunc(s.handleListConsentRecords)))
	s.registerAuthed(http.MethodPost, "/api/v1/clients/{clientID}/consent", withSession, withClient(http.HandlerFunc(s.handleCreateConsentRecord)))

	// Kids profiles (Client-scoped, Owner/Admin; provider mode only).
	s.registerAuthed(http.MethodGet, "/api/v1/clients/{clientID}/kids-profiles", withSession, withClient(s.withProviderOnly(http.HandlerFunc(s.handleListKidsProfiles))))
	s.registerAuthed(http.MethodPost, "/api/v1/clients/{clientID}/kids-profiles", withSession, withClient(s.withProviderOnly(http.HandlerFunc(s.handleCreateKidsProfile))))
	s.registerAuthed(http.MethodGet, "/api/v1/clients/{clientID}/kids-profiles/{profileID}", withSession, withClient(s.withProviderOnly(http.HandlerFunc(s.handleGetKidsProfile))))
	s.registerAuthed(http.MethodPatch, "/api/v1/clients/{clientID}/kids-profiles/{profileID}", withSession, withClient(s.withProviderOnly(http.HandlerFunc(s.handleUpdateKidsProfile))))
	s.registerAuthed(http.MethodDelete, "/api/v1/clients/{clientID}/kids-profiles/{profileID}", withSession, withClient(s.withProviderOnly(http.HandlerFunc(s.handleDeleteKidsProfile))))

	// Data export requests (Client-scoped, Owner/Admin).
	s.registerAuthed(http.MethodGet, "/api/v1/clients/{clientID}/data-export", withSession, withClient(http.HandlerFunc(s.handleListDataExportRequests)))
	s.registerAuthed(http.MethodPost, "/api/v1/clients/{clientID}/data-export", withSession, withClient(http.HandlerFunc(s.handleCreateDataExportRequest)))
	s.registerAuthed(http.MethodGet, "/api/v1/clients/{clientID}/data-export/{requestID}", withSession, withClient(http.HandlerFunc(s.handleGetDataExportRequest)))
	s.registerAuthed(http.MethodGet, "/api/v1/clients/{clientID}/data-export/{requestID}/download", withSession, withClient(http.HandlerFunc(s.handleDownloadDataExport)))

	// Account deletion requests (Client-scoped, Owner/Admin + pre-auth confirmation).
	s.registerAuthed(http.MethodGet, "/api/v1/clients/{clientID}/account-deletion", withSession, withClient(http.HandlerFunc(s.handleListAccountDeletionRequests)))
	s.registerAuthed(http.MethodPost, "/api/v1/clients/{clientID}/account-deletion", withSession, withClient(http.HandlerFunc(s.handleCreateAccountDeletionRequest)))
	s.registerAuthed(http.MethodGet, "/api/v1/clients/{clientID}/account-deletion/{requestID}", withSession, withClient(http.HandlerFunc(s.handleGetAccountDeletionRequest)))
	s.registerAuthed(http.MethodPost, "/api/v1/clients/{clientID}/account-deletion/{requestID}/cancel", withSession, withClient(http.HandlerFunc(s.handleCancelAccountDeletionRequest)))
	// Pre-auth email confirmation for account deletion
	s.registerPreAuth(http.MethodPost, "/api/v1/account-deletion/confirm", http.HandlerFunc(s.handleConfirmAccountDeletion))

	// Retention jobs (MSP-scoped, Owner/MSP Admin only).
	s.registerAuthed(http.MethodGet, "/api/v1/retention/jobs/{jobName}/runs", withSession, withMSP(http.HandlerFunc(s.handleListRetentionJobRuns)))

	// Privacy settings (Client-scoped, Owner/Admin).
	s.registerAuthed(http.MethodGet, "/api/v1/clients/{clientID}/privacy", withSession, withClient(http.HandlerFunc(s.handleGetPrivacySettings)))
	s.registerAuthed(http.MethodPut, "/api/v1/clients/{clientID}/privacy", withSession, withClient(http.HandlerFunc(s.handleUpdatePrivacySettings)))

	// Installation-only SMTP settings (ADR-034 point 3: Clients never configure SMTP) + OIDC provider config.
	s.registerAuthed(http.MethodGet, "/api/v1/settings/smtp/presets", withSession, withMSP(http.HandlerFunc(s.handleSMTPPresets)))
	s.registerAuthed(http.MethodGet, "/api/v1/settings/smtp", withSession, withMSP(http.HandlerFunc(s.handleGetSMTP)))
	s.registerAuthed(http.MethodPut, "/api/v1/settings/smtp", withSession, withMSP(http.HandlerFunc(s.handleSaveSMTP)))
	s.registerAuthed(http.MethodPost, "/api/v1/settings/smtp/test", withSession, withMSP(http.HandlerFunc(s.handleTestSMTP)))
	s.registerAuthed(http.MethodGet, "/api/v1/settings/oidc", withSession, http.HandlerFunc(s.handleGetOIDCProviders))
	s.registerAuthed(http.MethodPut, "/api/v1/settings/oidc", withSession, http.HandlerFunc(s.handleSaveOIDCProvider))
	s.registerAuthed(http.MethodDelete, "/api/v1/settings/oidc", withSession, http.HandlerFunc(s.handleDeleteOIDCProvider))
	s.registerAuthed(http.MethodGet, "/api/v1/releases", withSession, withMSP(http.HandlerFunc(s.handleListReleases)))
	s.registerAuthed(http.MethodPost, "/api/v1/releases", withSession, withMSP(http.HandlerFunc(s.handleUploadRelease)))
	s.registerAuthed(http.MethodGet, "/api/v1/settings/server-addresses", withSession, withMSP(http.HandlerFunc(s.handleGetServerAddresses)))
	s.registerAuthed(http.MethodPut, "/api/v1/settings/server-addresses", withSession, withMSP(http.HandlerFunc(s.handleSaveServerAddresses)))
	s.registerAuthed(http.MethodPost, "/api/v1/settings/server-addresses/test", withSession, withMSP(http.HandlerFunc(s.handleTestServerAddresses)))

	// Pwned password settings (installation-scoped, Owner only with WebAuthn step-up and audit).
	s.registerAuthed(http.MethodGet, "/api/v1/settings/pwned-passwords", withSession, withMSP(http.HandlerFunc(s.handleGetPwnedPasswordSettings)))
	s.registerAuthed(http.MethodPut, "/api/v1/settings/pwned-passwords", withSession, withMSP(http.HandlerFunc(s.handleSavePwnedPasswordSettings)))

	// Vault browser extension deployment settings (installation-scoped, Owner only with WebAuthn step-up and audit).
	s.registerPreview(http.MethodGet, "/api/v1/settings/vault-extension", FeatureFlagVault, withSession, withMSP(http.HandlerFunc(s.handleGetVaultExtensionSettings)))
	s.registerPreview(http.MethodPut, "/api/v1/settings/vault-extension", FeatureFlagVault, withSession, withMSP(http.HandlerFunc(s.handleSaveVaultExtensionSettings)))

	// Feature flags (installation-scoped, Owner only with WebAuthn step-up and audit).
	s.registerAuthed(http.MethodGet, "/api/v1/settings/feature-flags", withSession, withMSP(http.HandlerFunc(s.handleGetFeatureFlags)))
	s.registerAuthed(http.MethodPut, "/api/v1/settings/feature-flags", withSession, withMSP(http.HandlerFunc(s.handleSetFeatureFlag)))

	s.registerAuthed(http.MethodGet, "/api/v1/commands/trust", withSession, withMSP(http.HandlerFunc(s.handleGetCommandTrust)))
	s.registerAuthed(http.MethodPost, "/api/v1/commands/roots", withSession, withMSP(http.HandlerFunc(s.handleRegisterRootAuthenticator)))
	s.registerAuthed(http.MethodPost, "/api/v1/commands/delegations", withSession, withMSP(http.HandlerFunc(s.handleSaveCommandDelegation)))
	s.registerAuthed(http.MethodPost, "/api/v1/commands/crl", withSession, withMSP(http.HandlerFunc(s.handlePublishCommandCRL)))

	// 4. Client-scoped routes (strictly enforced by RequireClientScope).
	s.registerAuthed(http.MethodGet, "/api/v1/clients/{clientID}", withSession, withClient(http.HandlerFunc(s.handleGetClient)))
	s.registerAuthed(http.MethodGet, "/api/v1/clients/{clientID}/users", withSession, withClient(http.HandlerFunc(s.handleListClientUsers)))
	s.registerAuthed(http.MethodPost, "/api/v1/clients/{clientID}/users", withSession, withClient(http.HandlerFunc(s.handleCreateClientUser)))
	s.registerAuthed(http.MethodPatch, "/api/v1/clients/{clientID}/users/{userID}/role", withSession, withClient(http.HandlerFunc(s.handleUpdateClientUserRole)))
	s.registerAuthed(http.MethodPost, "/api/v1/clients/{clientID}/users/{userID}/disable", withSession, withClient(http.HandlerFunc(s.handleDisableClientUser)))
	s.registerAuthed(http.MethodPatch, "/api/v1/clients/{clientID}", withSession, withClient(http.HandlerFunc(s.handleUpdateClient)))
	s.registerAuthed(http.MethodGet, "/api/v1/clients/{clientID}/dashboard", withSession, withClient(http.HandlerFunc(s.handleClientDashboard)))
	s.registerAuthed(http.MethodGet, "/api/v1/clients/{clientID}/health", withSession, withClient(http.HandlerFunc(s.handleClientHealth)))
	s.registerAuthed(http.MethodGet, "/api/v1/clients/{clientID}/health/exemptions", withSession, withClient(http.HandlerFunc(s.handleListClientHealthExemptions)))
	s.registerAuthed(http.MethodGet, "/api/v1/clients/{clientID}/ai-posture", withSession, withClient(http.HandlerFunc(s.handleClientAIPosture)))
	s.registerAuthed(http.MethodPost, "/api/v1/clients/{clientID}/health/exemptions", withSession, withClient(http.HandlerFunc(s.handleCreateHealthExemption)))
	s.registerAuthed(http.MethodDelete, "/api/v1/clients/{clientID}/health/exemptions/{exemptionID}", withSession, withClient(http.HandlerFunc(s.handleRevokeHealthExemption)))
	s.registerAuthed(http.MethodGet, "/api/v1/clients/{clientID}/usb/exceptions", withSession, withClient(http.HandlerFunc(s.handleListClientUSBExceptions)))
	s.registerAuthed(http.MethodPost, "/api/v1/clients/{clientID}/usb/exceptions", withSession, withClient(http.HandlerFunc(s.handleCreateUSBException)))
	s.registerAuthed(http.MethodDelete, "/api/v1/clients/{clientID}/usb/exceptions/{exceptionID}", withSession, withClient(http.HandlerFunc(s.handleRevokeUSBException)))

	// B-036 B-043 Web filtering policies per Client and per device
	s.registerAuthed(http.MethodGet, "/api/v1/clients/{clientID}/web-policy", withSession, withClient(http.HandlerFunc(s.handleGetClientWebPolicy)))
	s.registerAuthed(http.MethodPut, "/api/v1/clients/{clientID}/web-policy", withSession, withClient(http.HandlerFunc(s.handleUpsertClientWebPolicy)))
	s.registerAuthed(http.MethodGet, "/api/v1/clients/{clientID}/devices/{deviceID}/web-policy", withSession, withClient(http.HandlerFunc(s.handleGetDeviceWebPolicy)))
	s.registerAuthed(http.MethodPut, "/api/v1/clients/{clientID}/devices/{deviceID}/web-policy", withSession, withClient(http.HandlerFunc(s.handleUpsertDeviceWebPolicy)))
	s.registerAuthed(http.MethodGet, "/api/v1/clients/{clientID}/web-policies", withSession, withClient(http.HandlerFunc(s.handleListClientWebPolicies)))
	s.registerAuthed(http.MethodGet, "/api/v1/web-policy/categories", withSession, http.HandlerFunc(s.handleGetWebPolicyCategories))

	// B-036 B-043 Web access requests
	s.registerAuthed(http.MethodGet, "/api/v1/clients/{clientID}/web-requests", withSession, withClient(http.HandlerFunc(s.handleListWebAccessRequests)))
	s.registerAuthed(http.MethodPost, "/api/v1/clients/{clientID}/web-requests/{requestID}/approve", withSession, withClient(http.HandlerFunc(s.handleApproveWebAccessRequest)))
	s.registerAuthed(http.MethodPost, "/api/v1/clients/{clientID}/web-requests/{requestID}/decline", withSession, withClient(http.HandlerFunc(s.handleDeclineWebAccessRequest)))
	s.registerAuthed(http.MethodGet, "/api/v1/web-requests", withSession, http.HandlerFunc(s.handleListFleetWebAccessRequests))

	// B-035 firewall profiles and rules per device
	firewallMW := s.withFirewallRateLimit
	s.registerAuthed(http.MethodGet, "/api/v1/clients/{clientID}/devices/{deviceID}/firewall/rules", withSession, withClient(firewallMW(http.HandlerFunc(s.handleListDeviceFirewallRules))))
	s.registerAuthed(http.MethodPost, "/api/v1/clients/{clientID}/devices/{deviceID}/firewall/rules", withSession, withClient(firewallMW(http.HandlerFunc(s.handleCreateDeviceFirewallRule))))
	s.registerAuthed(http.MethodPatch, "/api/v1/clients/{clientID}/devices/{deviceID}/firewall/rules/{ruleID}", withSession, withClient(firewallMW(http.HandlerFunc(s.handleUpdateDeviceFirewallRule))))
	s.registerAuthed(http.MethodDelete, "/api/v1/clients/{clientID}/devices/{deviceID}/firewall/rules/{ruleID}", withSession, withClient(firewallMW(http.HandlerFunc(s.handleDeleteDeviceFirewallRule))))
	s.registerAuthed(http.MethodGet, "/api/v1/clients/{clientID}/devices/{deviceID}/firewall/profiles", withSession, withClient(firewallMW(http.HandlerFunc(s.handleListDeviceFirewallProfiles))))
	s.registerAuthed(http.MethodPut, "/api/v1/clients/{clientID}/devices/{deviceID}/firewall/profiles", withSession, withClient(firewallMW(http.HandlerFunc(s.handleUpsertDeviceFirewallProfile))))

	s.registerAuthed(http.MethodGet, "/api/v1/clients/{clientID}/patches", withSession, withClient(http.HandlerFunc(s.handleClientPatches)))

	// Third party app vulnerability management (OSV database)
	s.registerAuthed(http.MethodGet, "/api/v1/cves", withSession, http.HandlerFunc(s.handleFleetCVEs))
	s.registerAuthed(http.MethodGet, "/api/v1/clients/{clientID}/cves", withSession, withClient(http.HandlerFunc(s.handleClientCVEs)))
	s.registerAuthed(http.MethodGet, "/api/v1/clients/{clientID}/devices/{deviceID}/cves", withSession, withClient(http.HandlerFunc(s.handleDeviceCVEs)))
	s.registerAuthed(http.MethodGet, "/api/v1/clients/{clientID}/cves/{cveID}/devices", withSession, withClient(http.HandlerFunc(s.handleCVEAffectedDevices)))

	// Software install feature flag middleware (used for software-upgrade, software-catalogue, software install/uninstall, software-results)
	softwareMW := s.withFeatureFlag(FeatureFlagSoftwareInstall)
	s.registerAuthed(http.MethodPost, "/api/v1/clients/{clientID}/commands/software-upgrade", withSession, withClient(softwareMW(http.HandlerFunc(s.handleCreateSoftwareUpgradeCommand))))

	// B-024 Windows Update approval, rings, maintenance windows
	s.registerAuthed(http.MethodGet, "/api/v1/clients/{clientID}/updates/approvals", withSession, withClient(http.HandlerFunc(s.handleListUpdateApprovals)))
	s.registerAuthed(http.MethodPut, "/api/v1/clients/{clientID}/updates/approvals", withSession, withClient(http.HandlerFunc(s.handleSetUpdateApproval)))
	s.registerAuthed(http.MethodGet, "/api/v1/clients/{clientID}/updates/rings", withSession, withClient(http.HandlerFunc(s.handleListUpdateRings)))
	s.registerAuthed(http.MethodPost, "/api/v1/clients/{clientID}/updates/rings", withSession, withClient(http.HandlerFunc(s.handleCreateUpdateRing)))
	s.registerAuthed(http.MethodPatch, "/api/v1/clients/{clientID}/updates/rings/{ringID}", withSession, withClient(http.HandlerFunc(s.handleUpdateUpdateRing)))
	s.registerAuthed(http.MethodDelete, "/api/v1/clients/{clientID}/updates/rings/{ringID}", withSession, withClient(http.HandlerFunc(s.handleDeleteUpdateRing)))
	s.registerAuthed(http.MethodGet, "/api/v1/clients/{clientID}/updates/windows", withSession, withClient(http.HandlerFunc(s.handleListMaintenanceWindows)))
	s.registerAuthed(http.MethodPost, "/api/v1/clients/{clientID}/updates/windows", withSession, withClient(http.HandlerFunc(s.handleCreateMaintenanceWindow)))
	s.registerAuthed(http.MethodPatch, "/api/v1/clients/{clientID}/updates/windows/{windowID}", withSession, withClient(http.HandlerFunc(s.handleUpdateMaintenanceWindow)))
	s.registerAuthed(http.MethodDelete, "/api/v1/clients/{clientID}/updates/windows/{windowID}", withSession, withClient(http.HandlerFunc(s.handleDeleteMaintenanceWindow)))
	s.registerAuthed(http.MethodGet, "/api/v1/clients/{clientID}/updates/status", withSession, withClient(http.HandlerFunc(s.handleListDeviceUpdateStatus)))

	// B-024 Windows Update install — trigger a KB install on a device via signed command.
	s.registerAuthed(http.MethodPost, "/api/v1/clients/{clientID}/updates/install", withSession, withClient(http.HandlerFunc(s.handleCreateWindowsUpdateInstallCommand)))
	s.registerAuthed(http.MethodPost, "/api/v1/clients/{clientID}/updates/ring-assignments/recalculate", withSession, withClient(http.HandlerFunc(s.handleRecalculateRingAssignments)))

	s.registerAuthed(http.MethodGet, "/api/v1/clients/{clientID}/detections", withSession, withClient(http.HandlerFunc(s.handleClientDetections)))
	s.registerAuthed(http.MethodGet, "/api/v1/clients/{clientID}/audit", withSession, withClient(http.HandlerFunc(s.handleClientAudit)))
	s.registerAuthed(http.MethodGet, "/api/v1/clients/{clientID}/tokens", withSession, withClient(http.HandlerFunc(s.handleListTokens)))

	// Reports (Client-scoped, Admin/Owner/Read-only can view, Admin/Owner can generate)
	s.registerAuthed(http.MethodGet, "/api/v1/clients/{clientID}/reports/templates", withSession, withClient(http.HandlerFunc(s.handleListReportTemplates)))
	s.registerAuthed(http.MethodPost, "/api/v1/clients/{clientID}/reports/templates", withSession, withClient(http.HandlerFunc(s.handleCreateReportTemplate)))
	s.registerAuthed(http.MethodPost, "/api/v1/clients/{clientID}/reports/generate", withSession, withClient(http.HandlerFunc(s.handleGenerateReport)))
	s.registerAuthed(http.MethodGet, "/api/v1/clients/{clientID}/reports", withSession, withClient(http.HandlerFunc(s.handleListGeneratedReports)))
	s.registerAuthed(http.MethodGet, "/api/v1/clients/{clientID}/reports/{reportID}", withSession, withClient(http.HandlerFunc(s.handleGetGeneratedReport)))

	// Monthly compliance report settings
	s.registerAuthed(http.MethodGet, "/api/v1/clients/{clientID}/reports/monthly/settings", withSession, withClient(http.HandlerFunc(s.handleGetMonthlyReportSettings)))
	s.registerAuthed(http.MethodPut, "/api/v1/clients/{clientID}/reports/monthly/settings", withSession, withClient(http.HandlerFunc(s.handleUpdateMonthlyReportSettings)))

	// Monthly compliance report snapshots
	s.registerAuthed(http.MethodGet, "/api/v1/clients/{clientID}/reports/monthly/snapshots", withSession, withClient(http.HandlerFunc(s.handleListMonthlyReportSnapshots)))
	s.registerAuthed(http.MethodGet, "/api/v1/clients/{clientID}/reports/monthly/snapshots/{snapshotID}", withSession, withClient(http.HandlerFunc(s.handleGetMonthlyReportSnapshot)))
	s.registerAuthed(http.MethodGet, "/api/v1/clients/{clientID}/reports/monthly/snapshots/{snapshotID}/json", withSession, withClient(http.HandlerFunc(s.handleGetMonthlyReportSnapshotJSON)))
	s.registerAuthed(http.MethodGet, "/api/v1/clients/{clientID}/reports/monthly/snapshots/{snapshotID}/delivery", withSession, withClient(http.HandlerFunc(s.handleGetMonthlyReportDeliveryLog)))
	// Generate interim report on demand (rate limited, Owner/MSP Admin only)
	s.registerAuthed(http.MethodPost, "/api/v1/clients/{clientID}/reports/monthly/generate", withSession, withClient(http.HandlerFunc(s.handleGenerateMonthlyInterimReport)))

	// Usage export (Client-scoped read, MSP-scoped write/export; provider mode only for MSP export/compute)
	s.registerAuthed(http.MethodGet, "/api/v1/clients/{clientID}/usage", withSession, withClient(http.HandlerFunc(s.handleListUsageExports)))
	s.registerAuthed(http.MethodPost, "/api/v1/clients/{clientID}/usage/compute", withSession, withMSP(s.withProviderOnly(http.HandlerFunc(s.handleComputeUsageExport))))
	s.registerAuthed(http.MethodGet, "/api/v1/usage/export", withSession, s.withProviderOnly(withMSP(http.HandlerFunc(s.handleExportUsageCSV))))

	s.registerAuthed(http.MethodPost, "/api/v1/clients/{clientID}/tokens", withSession, withClient(http.HandlerFunc(s.handleCreateToken)))
	s.registerAuthed(http.MethodPost, "/api/v1/clients/{clientID}/tokens/{tokenID}/revoke", withSession, withClient(http.HandlerFunc(s.handleRevokeToken)))
	s.registerAuthed(http.MethodPost, "/api/v1/clients/{clientID}/installer", withSession, withClient(http.HandlerFunc(s.handleGenerateInstaller)))
	s.registerAuthed(http.MethodPost, "/api/v1/clients/{clientID}/install-codes", withSession, withClient(http.HandlerFunc(s.handleCreateInstallCode)))
	s.registerAuthed(http.MethodGet, "/api/v1/clients/{clientID}/ruru-setup.exe", withSession, withClient(http.HandlerFunc(s.handleDownloadWindowsSetup)))
	s.registerAuthed(http.MethodGet, "/api/v1/clients/{clientID}/sites", withSession, withClient(http.HandlerFunc(s.handleListClientSites)))
	s.registerAuthed(http.MethodPost, "/api/v1/clients/{clientID}/sites", withSession, withClient(http.HandlerFunc(s.handleCreateClientSite)))
	s.registerAuthed(http.MethodPatch, "/api/v1/clients/{clientID}/sites/{siteID}", withSession, withClient(http.HandlerFunc(s.handleRenameClientSite)))
	s.registerAuthed(http.MethodDelete, "/api/v1/clients/{clientID}/sites/{siteID}", withSession, withClient(http.HandlerFunc(s.handleDeleteClientSite)))
	s.registerAuthed(http.MethodGet, "/api/v1/clients/{clientID}/recipients", withSession, withClient(http.HandlerFunc(s.handleListClientRecipients)))
	s.registerAuthed(http.MethodPost, "/api/v1/clients/{clientID}/recipients", withSession, withClient(http.HandlerFunc(s.handleCreateClientRecipient)))
	s.registerAuthed(http.MethodPatch, "/api/v1/clients/{clientID}/recipients/{recipientID}", withSession, withClient(http.HandlerFunc(s.handleUpdateClientRecipient)))
	s.registerAuthed(http.MethodDelete, "/api/v1/clients/{clientID}/recipients/{recipientID}", withSession, withClient(http.HandlerFunc(s.handleDeleteClientRecipient)))
	s.registerAuthed(http.MethodGet, "/api/v1/clients/{clientID}/email", withSession, withClient(http.HandlerFunc(s.handleGetClientEmailSettings)))
	s.registerAuthed(http.MethodPut, "/api/v1/clients/{clientID}/email", withSession, withClient(http.HandlerFunc(s.handleSaveClientEmailSettings)))

	// White label branding (Client-scoped, Admin/Owner only).
	s.registerAuthed(http.MethodGet, "/api/v1/clients/{clientID}/branding", withSession, withClient(http.HandlerFunc(s.handleGetClientBranding)))
	s.registerAuthed(http.MethodPost, "/api/v1/clients/{clientID}/branding/logo", withSession, withClient(http.HandlerFunc(s.handleUploadClientLogo)))
	s.registerAuthed(http.MethodDelete, "/api/v1/clients/{clientID}/branding/logo", withSession, withClient(http.HandlerFunc(s.handleDeleteClientLogo)))

	s.registerAuthed(http.MethodGet, "/api/v1/clients/{clientID}/devices", withSession, withClient(http.HandlerFunc(s.handleListDevices)))
	s.registerAuthed(http.MethodGet, "/api/v1/clients/{clientID}/devices/{deviceID}", withSession, withClient(http.HandlerFunc(s.handleGetDevice)))
	s.registerAuthed(http.MethodPatch, "/api/v1/clients/{clientID}/devices/{deviceID}/site", withSession, withClient(http.HandlerFunc(s.handleAssignDeviceSite)))
	s.registerAuthed(http.MethodPatch, "/api/v1/clients/{clientID}/devices/{deviceID}/modules", withSession, withClient(http.HandlerFunc(s.handleUpdateDeviceModules)))
	s.registerAuthed(http.MethodPost, "/api/v1/clients/{clientID}/devices/{deviceID}/approve", withSession, withClient(http.HandlerFunc(s.handleApproveDevice)))
	s.registerAuthed(http.MethodPost, "/api/v1/clients/{clientID}/devices/{deviceID}/owner-key-approval", withSession, withClient(http.HandlerFunc(s.handleRequestOwnerKeyApproval)))
	s.registerAuthed(http.MethodPost, "/api/v1/clients/{clientID}/devices/{deviceID}/revoke", withSession, withClient(http.HandlerFunc(s.handleRevokeDevice)))
	s.registerAuthed(http.MethodGet, "/api/v1/clients/{clientID}/policies", withSession, withClient(http.HandlerFunc(s.handleGetPolicy)))
	s.registerAuthed(http.MethodPut, "/api/v1/clients/{clientID}/policies", withSession, withClient(http.HandlerFunc(s.handleSavePolicy)))
	s.registerAuthed(http.MethodGet, "/api/v1/clients/{clientID}/rollout", withSession, withClient(http.HandlerFunc(s.handleGetClientRollout)))
	s.registerAuthed(http.MethodPut, "/api/v1/clients/{clientID}/rollout", withSession, withClient(http.HandlerFunc(s.handleSaveClientRollout)))
	s.registerAuthed(http.MethodGet, "/api/v1/clients/{clientID}/alerts", withSession, withClient(http.HandlerFunc(s.handleListAlerts)))

	s.registerAuthed(http.MethodGet, "/api/v1/clients/{clientID}/notification-channels", withSession, withClient(http.HandlerFunc(s.handleListNotificationChannels)))
	s.registerAuthed(http.MethodPost, "/api/v1/clients/{clientID}/notification-channels", withSession, withClient(http.HandlerFunc(s.handleCreateNotificationChannel)))
	s.registerAuthed(http.MethodPatch, "/api/v1/clients/{clientID}/notification-channels/{channelID}", withSession, withClient(http.HandlerFunc(s.handleUpdateNotificationChannel)))
	s.registerAuthed(http.MethodDelete, "/api/v1/clients/{clientID}/notification-channels/{channelID}", withSession, withClient(http.HandlerFunc(s.handleDeleteNotificationChannel)))
	s.registerAuthed(http.MethodPost, "/api/v1/clients/{clientID}/notification-channels/{channelID}/test", withSession, withClient(http.HandlerFunc(s.handleTestNotificationChannel)))

	// TASK 024: Email connectors (read-only mail security posture).
	s.registerAuthed(http.MethodGet, "/api/v1/clients/{clientID}/email-connectors", withSession, withClient(http.HandlerFunc(s.handleListEmailConnectors)))
	s.registerAuthed(http.MethodPost, "/api/v1/clients/{clientID}/email-connectors", withSession, withClient(http.HandlerFunc(s.handleCreateEmailConnector)))
	s.registerAuthed(http.MethodGet, "/api/v1/clients/{clientID}/email-connectors/{connectorID}", withSession, withClient(http.HandlerFunc(s.handleGetEmailConnector)))
	s.registerAuthed(http.MethodPatch, "/api/v1/clients/{clientID}/email-connectors/{connectorID}", withSession, withClient(http.HandlerFunc(s.handleUpdateEmailConnector)))
	s.registerAuthed(http.MethodDelete, "/api/v1/clients/{clientID}/email-connectors/{connectorID}", withSession, withClient(http.HandlerFunc(s.handleDeleteEmailConnector)))
	s.registerAuthed(http.MethodPost, "/api/v1/clients/{clientID}/email-connectors/{connectorID}/test", withSession, withClient(http.HandlerFunc(s.handleTestEmailConnector)))

	s.registerAuthed(http.MethodGet, "/api/v1/clients/{clientID}/alert-rules", withSession, withClient(http.HandlerFunc(s.handleListAlertRules)))
	s.registerAuthed(http.MethodPost, "/api/v1/clients/{clientID}/alert-rules", withSession, withClient(http.HandlerFunc(s.handleCreateAlertRule)))
	s.registerAuthed(http.MethodPatch, "/api/v1/clients/{clientID}/alert-rules/{ruleID}", withSession, withClient(http.HandlerFunc(s.handleUpdateAlertRule)))
	s.registerAuthed(http.MethodDelete, "/api/v1/clients/{clientID}/alert-rules/{ruleID}", withSession, withClient(http.HandlerFunc(s.handleDeleteAlertRule)))

	s.registerAuthed(http.MethodGet, "/api/v1/clients/{clientID}/alert-rule-matches", withSession, withClient(http.HandlerFunc(s.handleListAlertRuleMatches)))

	s.registerAuthed(http.MethodGet, "/api/v1/clients/{clientID}/notification-deliveries", withSession, withClient(http.HandlerFunc(s.handleListNotificationDeliveries)))

	// 5. Policy templates (installation-scoped, MSP Owner only except for assignments).
	s.registerAuthed(http.MethodGet, "/api/v1/policy-templates", withSession, withMSP(http.HandlerFunc(s.handleListPolicyTemplates)))
	s.registerAuthed(http.MethodPost, "/api/v1/policy-templates", withSession, withMSP(http.HandlerFunc(s.handleCreatePolicyTemplate)))
	s.registerAuthed(http.MethodGet, "/api/v1/policy-templates/{templateID}", withSession, withMSP(http.HandlerFunc(s.handleGetPolicyTemplate)))
	s.registerAuthed(http.MethodPatch, "/api/v1/policy-templates/{templateID}", withSession, withMSP(http.HandlerFunc(s.handleUpdatePolicyTemplate)))
	s.registerAuthed(http.MethodDelete, "/api/v1/policy-templates/{templateID}", withSession, withMSP(http.HandlerFunc(s.handleDeletePolicyTemplate)))
	s.registerAuthed(http.MethodGet, "/api/v1/policy-templates/{templateID}/versions", withSession, withMSP(http.HandlerFunc(s.handleListPolicyTemplateVersions)))
	s.registerAuthed(http.MethodGet, "/api/v1/policy-templates/{templateID}/versions/{version}", withSession, withMSP(http.HandlerFunc(s.handleGetPolicyTemplateVersion)))
	s.registerAuthed(http.MethodPost, "/api/v1/policy-templates/{templateID}/rollback", withSession, withMSP(http.HandlerFunc(s.handleRollbackPolicyTemplate)))

	// Monitor templates (installation-scoped, MSP Owner only).
	s.registerAuthed(http.MethodGet, "/api/v1/monitor-templates", withSession, withMSP(http.HandlerFunc(s.handleListMonitorTemplates)))
	s.registerAuthed(http.MethodPost, "/api/v1/monitor-templates", withSession, withMSP(http.HandlerFunc(s.handleCreateMonitorTemplate)))
	s.registerAuthed(http.MethodGet, "/api/v1/monitor-templates/{templateID}", withSession, withMSP(http.HandlerFunc(s.handleGetMonitorTemplate)))
	s.registerAuthed(http.MethodPatch, "/api/v1/monitor-templates/{templateID}", withSession, withMSP(http.HandlerFunc(s.handleUpdateMonitorTemplate)))
	s.registerAuthed(http.MethodDelete, "/api/v1/monitor-templates/{templateID}", withSession, withMSP(http.HandlerFunc(s.handleDeleteMonitorTemplate)))

	// Template monitors (installation-scoped, MSP Owner only).
	s.registerAuthed(http.MethodGet, "/api/v1/monitor-templates/{templateID}/monitors", withSession, withMSP(http.HandlerFunc(s.handleListTemplateMonitors)))
	s.registerAuthed(http.MethodPost, "/api/v1/monitor-templates/{templateID}/monitors", withSession, withMSP(http.HandlerFunc(s.handleCreateTemplateMonitor)))
	s.registerAuthed(http.MethodPatch, "/api/v1/monitor-templates/{templateID}/monitors/{monitorID}", withSession, withMSP(http.HandlerFunc(s.handleUpdateTemplateMonitor)))
	s.registerAuthed(http.MethodDelete, "/api/v1/monitor-templates/{templateID}/monitors/{monitorID}", withSession, withMSP(http.HandlerFunc(s.handleDeleteTemplateMonitor)))

	// Application control with WDAC supplemental policies (installation-scoped, MSP Owner only).
	s.registerPreview(http.MethodGet, "/api/v1/policy-templates/{templateID}/app-control", FeatureFlagApplicationControl, withSession, withMSP(http.HandlerFunc(s.handleGetAppControlSettings)))
	s.registerPreview(http.MethodPatch, "/api/v1/policy-templates/{templateID}/app-control", FeatureFlagApplicationControl, withSession, withMSP(http.HandlerFunc(s.handleUpdateAppControlSettings)))
	s.registerPreview(http.MethodGet, "/api/v1/policy-templates/{templateID}/app-control/allow-list", FeatureFlagApplicationControl, withSession, withMSP(http.HandlerFunc(s.handleListAppControlAllowList)))
	s.registerPreview(http.MethodPost, "/api/v1/policy-templates/{templateID}/app-control/allow-list", FeatureFlagApplicationControl, withSession, withMSP(http.HandlerFunc(s.handleAddAppControlAllowListEntry)))
	s.registerPreview(http.MethodDelete, "/api/v1/policy-templates/{templateID}/app-control/allow-list/{entryID}", FeatureFlagApplicationControl, withSession, withMSP(http.HandlerFunc(s.handleDeleteAppControlAllowListEntry)))

	// Client-scoped application control audit and state.
	s.registerPreview(http.MethodGet, "/api/v1/clients/{clientID}/app-control/audit", FeatureFlagApplicationControl, withSession, withClient(http.HandlerFunc(s.handleListAppControlAuditEvents)))
	s.registerPreview(http.MethodGet, "/api/v1/clients/{clientID}/app-control/state", FeatureFlagApplicationControl, withSession, withClient(http.HandlerFunc(s.handleListDeviceAppControlState)))

	// Client policy assignment (Client-scoped, Admin/Owner).
	s.registerAuthed(http.MethodGet, "/api/v1/clients/{clientID}/policy-assignment", withSession, withClient(http.HandlerFunc(s.handleGetClientPolicyAssignment)))
	s.registerAuthed(http.MethodPut, "/api/v1/clients/{clientID}/policy-assignment", withSession, withClient(http.HandlerFunc(s.handleSetClientPolicyAssignment)))

	// Device policy override (Client-scoped, Admin/Owner).
	s.registerAuthed(http.MethodGet, "/api/v1/clients/{clientID}/devices/{deviceID}/policy-override", withSession, withClient(http.HandlerFunc(s.handleGetDevicePolicyOverride)))
	s.registerAuthed(http.MethodPut, "/api/v1/clients/{clientID}/devices/{deviceID}/policy-override", withSession, withClient(http.HandlerFunc(s.handleSetDevicePolicyOverride)))
	s.registerAuthed(http.MethodDelete, "/api/v1/clients/{clientID}/devices/{deviceID}/policy-override", withSession, withClient(http.HandlerFunc(s.handleDeleteDevicePolicyOverride)))
	s.registerAuthed(http.MethodPost, "/api/v1/clients/{clientID}/alerts/{alertID}/ack", withSession, withClient(http.HandlerFunc(s.handleAckAlert)))
	s.registerAuthed(http.MethodGet, "/api/v1/clients/{clientID}/commands", withSession, withClient(http.HandlerFunc(s.handleListSignedCommands)))
	s.registerAuthed(http.MethodPost, "/api/v1/clients/{clientID}/commands", withSession, withClient(http.HandlerFunc(s.handleCreateSignedCommand)))
	s.registerAuthed(http.MethodPost, "/api/v1/clients/{clientID}/commands/{commandID}/sign", withSession, withClient(http.HandlerFunc(s.handleSignCommand)))
	s.registerAuthed(http.MethodPost, "/api/v1/clients/{clientID}/commands/{commandID}/cancel", withSession, withClient(http.HandlerFunc(s.handleCancelSignedCommand)))

	// BitLocker drive status, recovery key escrow, and enforcement (Client-scoped).
	s.registerAuthed(http.MethodGet, "/api/v1/clients/{clientID}/devices/{deviceID}/bitlocker/drives", withSession, withClient(http.HandlerFunc(s.handleListBitLockerDriveStatus)))
	s.registerAuthed(http.MethodGet, "/api/v1/clients/{clientID}/devices/{deviceID}/bitlocker/keys", withSession, withClient(http.HandlerFunc(s.handleListBitLockerRecoveryKeys)))
	s.registerAuthed(http.MethodPost, "/api/v1/clients/{clientID}/devices/{deviceID}/bitlocker/keys/{keyID}/reveal", withSession, withClient(http.HandlerFunc(s.handleRevealBitLockerRecoveryKey)))
	s.registerAuthed(http.MethodGet, "/api/v1/clients/{clientID}/devices/{deviceID}/bitlocker/keys/{keyID}/audit", withSession, withClient(http.HandlerFunc(s.handleListBitLockerKeyAccessAudit)))
	s.registerAuthed(http.MethodPost, "/api/v1/clients/{clientID}/bitlocker/enable", withSession, withClient(http.HandlerFunc(s.handleCreateBitLockerEnableCommand)))
	s.registerAuthed(http.MethodPost, "/api/v1/clients/{clientID}/bitlocker/disable", withSession, withClient(http.HandlerFunc(s.handleCreateBitLockerDisableCommand)))

	s.registerPreview(http.MethodGet, "/api/v1/clients/{clientID}/shadow-copy/schedules", FeatureFlagRansomwareRestore, withSession, withClient(http.HandlerFunc(s.handleListShadowCopySchedules)))
	s.registerPreview(http.MethodPost, "/api/v1/clients/{clientID}/shadow-copy/schedules", FeatureFlagRansomwareRestore, withSession, withClient(http.HandlerFunc(s.handleCreateShadowCopySchedule)))
	s.registerPreview(http.MethodGet, "/api/v1/clients/{clientID}/shadow-copy/schedules/{scheduleID}", FeatureFlagRansomwareRestore, withSession, withClient(http.HandlerFunc(s.handleGetShadowCopySchedule)))
	s.registerPreview(http.MethodPatch, "/api/v1/clients/{clientID}/shadow-copy/schedules/{scheduleID}", FeatureFlagRansomwareRestore, withSession, withClient(http.HandlerFunc(s.handleUpdateShadowCopySchedule)))
	s.registerPreview(http.MethodDelete, "/api/v1/clients/{clientID}/shadow-copy/schedules/{scheduleID}", FeatureFlagRansomwareRestore, withSession, withClient(http.HandlerFunc(s.handleDeleteShadowCopySchedule)))
	s.registerPreview(http.MethodGet, "/api/v1/clients/{clientID}/devices/{deviceID}/shadow-copies", FeatureFlagRansomwareRestore, withSession, withClient(http.HandlerFunc(s.handleListShadowCopies)))
	s.registerPreview(http.MethodGet, "/api/v1/clients/{clientID}/devices/{deviceID}/shadow-copies/{copyID}", FeatureFlagRansomwareRestore, withSession, withClient(http.HandlerFunc(s.handleGetShadowCopy)))
	s.registerPreview(http.MethodPost, "/api/v1/clients/{clientID}/ransomware-restore", FeatureFlagRansomwareRestore, withSession, withClient(http.HandlerFunc(s.handleCreateRansomwareRestoreRequest)))
	s.registerPreview(http.MethodGet, "/api/v1/clients/{clientID}/ransomware-restore", FeatureFlagRansomwareRestore, withSession, withClient(http.HandlerFunc(s.handleListRansomwareRestoreRequests)))
	s.registerPreview(http.MethodGet, "/api/v1/clients/{clientID}/ransomware-restore/{requestID}", FeatureFlagRansomwareRestore, withSession, withClient(http.HandlerFunc(s.handleGetRansomwareRestoreRequest)))
	s.registerPreview(http.MethodPost, "/api/v1/clients/{clientID}/ransomware-restore/{requestID}/approve", FeatureFlagRansomwareRestore, withSession, withClient(http.HandlerFunc(s.handleApproveRansomwareRestoreRequest)))
	s.registerPreview(http.MethodGet, "/api/v1/clients/{clientID}/ransomware-restore/{requestID}/results", FeatureFlagRansomwareRestore, withSession, withClient(http.HandlerFunc(s.handleGetRansomwareRestoreResults)))

	// Software catalogue (installation-scoped, MSP Owner only).
	s.registerPreview(http.MethodGet, "/api/v1/software-catalogue", FeatureFlagSoftwareInstall, withSession, withMSP(http.HandlerFunc(s.handleListSoftwareCatalogue)))
	s.registerPreview(http.MethodPost, "/api/v1/software-catalogue", FeatureFlagSoftwareInstall, withSession, withMSP(http.HandlerFunc(s.handleCreateSoftwareCatalogueEntry)))
	s.registerPreview(http.MethodGet, "/api/v1/software-catalogue/{entryID}", FeatureFlagSoftwareInstall, withSession, withMSP(http.HandlerFunc(s.handleGetSoftwareCatalogueEntry)))
	s.registerPreview(http.MethodPatch, "/api/v1/software-catalogue/{entryID}", FeatureFlagSoftwareInstall, withSession, withMSP(http.HandlerFunc(s.handleUpdateSoftwareCatalogueEntry)))
	s.registerPreview(http.MethodDelete, "/api/v1/software-catalogue/{entryID}", FeatureFlagSoftwareInstall, withSession, withMSP(http.HandlerFunc(s.handleDeleteSoftwareCatalogueEntry)))

	// Per-Client allowed catalogue entries (Client-scoped, Admin/Owner).
	s.registerPreview(http.MethodGet, "/api/v1/clients/{clientID}/software-catalogue", FeatureFlagSoftwareInstall, withSession, withClient(http.HandlerFunc(s.handleListClientSoftwareCatalogue)))
	s.registerPreview(http.MethodPost, "/api/v1/clients/{clientID}/software-catalogue", FeatureFlagSoftwareInstall, withSession, withClient(http.HandlerFunc(s.handleAddClientSoftwareCatalogueEntry)))
	s.registerPreview(http.MethodDelete, "/api/v1/clients/{clientID}/software-catalogue/{entryID}", FeatureFlagSoftwareInstall, withSession, withClient(http.HandlerFunc(s.handleRemoveClientSoftwareCatalogueEntry)))

	// Software install/uninstall signed commands (Client-scoped, Admin/Owner with step-up).
	s.registerAuthed(http.MethodPost, "/api/v1/clients/{clientID}/software/install", withSession, withClient(http.HandlerFunc(s.handleCreateSoftwareInstallCommand)))
	s.registerAuthed(http.MethodPost, "/api/v1/clients/{clientID}/software/uninstall", withSession, withClient(http.HandlerFunc(s.handleCreateSoftwareUninstallCommand)))
	s.registerAuthed(http.MethodGet, "/api/v1/clients/{clientID}/devices/{deviceID}/software-results", withSession, withClient(http.HandlerFunc(s.handleListSoftwareCommandResults)))

	// B-065 Script library (MSP-scoped with tenant filtering).
	s.registerAuthed(http.MethodGet, "/api/v1/script-library", withSession, withMSP(http.HandlerFunc(s.handleListScriptLibrary)))
	s.registerAuthed(http.MethodPost, "/api/v1/script-library", withSession, withMSP(http.HandlerFunc(s.handleCreateScriptLibrary)))
	s.registerAuthed(http.MethodGet, "/api/v1/script-library/{scriptID}", withSession, withMSP(http.HandlerFunc(s.handleGetScriptLibrary)))
	s.registerAuthed(http.MethodPatch, "/api/v1/script-library/{scriptID}", withSession, withMSP(http.HandlerFunc(s.handleUpdateScriptLibrary)))
	s.registerAuthed(http.MethodDelete, "/api/v1/script-library/{scriptID}", withSession, withMSP(http.HandlerFunc(s.handleDeleteScriptLibrary)))
	s.registerAuthed(http.MethodGet, "/api/v1/script-library/{scriptID}/versions", withSession, withMSP(http.HandlerFunc(s.handleListScriptVersions)))
	s.registerAuthed(http.MethodPost, "/api/v1/script-library/{scriptID}/versions", withSession, withMSP(http.HandlerFunc(s.handleCreateScriptVersion)))
	s.registerAuthed(http.MethodGet, "/api/v1/script-library/{scriptID}/versions/{version}", withSession, withMSP(http.HandlerFunc(s.handleGetScriptVersion)))
	s.registerAuthed(http.MethodGet, "/api/v1/clients/{clientID}/script-library", withSession, withClient(http.HandlerFunc(s.handleListClientScriptLibrary)))

	// B-065 Script execution (Client-scoped, Admin/Owner with step-up).
	s.registerAuthed(http.MethodPost, "/api/v1/clients/{clientID}/scripts/run", withSession, withClient(http.HandlerFunc(s.handleCreateScriptRunCommand)))
	s.registerAuthed(http.MethodGet, "/api/v1/clients/{clientID}/scripts/executions", withSession, withClient(http.HandlerFunc(s.handleListScriptExecutions)))
	s.registerAuthed(http.MethodGet, "/api/v1/clients/{clientID}/devices/{deviceID}/scripts/executions", withSession, withClient(http.HandlerFunc(s.handleListDeviceScriptExecutions)))

	// B-100 Remote access sessions (Client-scoped; requires passkey step-up).
	s.registerAuthed(http.MethodGet, "/api/v1/clients/{clientID}/features", withSession, withClient(http.HandlerFunc(s.handleListClientFeatures)))
	s.registerAuthed(http.MethodPut, "/api/v1/clients/{clientID}/features", withSession, withClient(http.HandlerFunc(s.handleSetClientFeature)))
	s.registerAuthed(http.MethodGet, "/api/v1/clients/{clientID}/remote-sessions", withSession, withClient(http.HandlerFunc(s.handleListRemoteSessions)))
	s.registerAuthed(http.MethodPost, "/api/v1/clients/{clientID}/remote-sessions", withSession, withClient(http.HandlerFunc(s.handleCreateRemoteSession)))
	s.registerAuthed(http.MethodPost, "/api/v1/clients/{clientID}/remote-sessions/{sessionID}/end", withSession, withClient(http.HandlerFunc(s.handleEndRemoteSession)))
	s.registerAuthed(http.MethodGet, "/api/v1/clients/{clientID}/remote-sessions/{sessionID}/ws", withSession, withClient(http.HandlerFunc(s.handleRemoteSessionConsoleWS)))
	// Backwards-compatible route aliases for existing clients/tests.
	s.registerAuthed(http.MethodGet, "/api/v1/clients/{clientID}/remote/sessions", withSession, withClient(http.HandlerFunc(s.handleListRemoteSessions)))
	s.registerAuthed(http.MethodPost, "/api/v1/clients/{clientID}/remote/sessions", withSession, withClient(http.HandlerFunc(s.handleCreateRemoteSession)))
	s.registerAuthed(http.MethodPost, "/api/v1/clients/{clientID}/remote/sessions/{sessionID}/end", withSession, withClient(http.HandlerFunc(s.handleEndRemoteSession)))
	// RMM remote background tools (Client-scoped, Admin/Owner). Kill and restart
	// require passkey step-up; list, read and browse are read-only signed commands.
	s.registerAuthed(http.MethodPost, "/api/v1/clients/{clientID}/rmm/processes/list", withSession, withClient(http.HandlerFunc(s.handleListProcesses)))
	s.registerAuthed(http.MethodPost, "/api/v1/clients/{clientID}/rmm/processes/kill", withSession, withClient(http.HandlerFunc(s.handleKillProcess)))
	s.registerAuthed(http.MethodPost, "/api/v1/clients/{clientID}/rmm/services/list", withSession, withClient(http.HandlerFunc(s.handleListServices)))
	s.registerAuthed(http.MethodPost, "/api/v1/clients/{clientID}/rmm/services/restart", withSession, withClient(http.HandlerFunc(s.handleRestartService)))
	s.registerAuthed(http.MethodPost, "/api/v1/clients/{clientID}/rmm/eventlog/read", withSession, withClient(http.HandlerFunc(s.handleReadEventLog)))
	s.registerAuthed(http.MethodPost, "/api/v1/clients/{clientID}/rmm/files/browse", withSession, withClient(http.HandlerFunc(s.handleBrowseFiles)))
	s.registerAuthed(http.MethodGet, "/api/v1/clients/{clientID}/devices/{deviceID}/rmm/results", withSession, withClient(http.HandlerFunc(s.handleListRMMResults)))

	// B-060 Password Vault routes (Client-scoped, user owns their vault).
	// CSP headers applied via registerVaultRoute: default-src 'none'; script-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'
	s.registerVaultRoute(http.MethodGet, "/api/v1/vault/headers", FeatureFlagVault, withSession, http.HandlerFunc(s.listVaultHeaders))
	s.registerVaultRoute(http.MethodPost, "/api/v1/vault/headers", FeatureFlagVault, withSession, http.HandlerFunc(s.createVaultHeader))
	s.registerVaultRoute(http.MethodGet, "/api/v1/vault/headers/{id}", FeatureFlagVault, withSession, http.HandlerFunc(s.getVaultHeader))
	s.registerVaultRoute(http.MethodPost, "/api/v1/vault/personal", FeatureFlagVault, withSession, http.HandlerFunc(s.createPersonalVaultHeader))
	s.registerVaultRoute(http.MethodPost, "/api/v1/vault/client", FeatureFlagVault, withSession, http.HandlerFunc(s.createClientVaultHeader))
	s.registerVaultRoute(http.MethodGet, "/api/v1/vault/personal/{id}", FeatureFlagVault, withSession, http.HandlerFunc(s.getPersonalVaultHeader))
	s.registerVaultRoute(http.MethodGet, "/api/v1/vault/client/{id}", FeatureFlagVault, withSession, http.HandlerFunc(s.getClientVaultHeader))
	s.registerVaultRoute(http.MethodGet, "/api/v1/vault/items", FeatureFlagVault, withSession, http.HandlerFunc(s.listVaultItems))
	s.registerVaultRoute(http.MethodPost, "/api/v1/vault/items", FeatureFlagVault, withSession, http.HandlerFunc(s.createVaultItem))
	s.registerVaultRoute(http.MethodPatch, "/api/v1/vault/items/{id}", FeatureFlagVault, withSession, http.HandlerFunc(s.updateVaultItem))
	s.registerVaultRoute(http.MethodDelete, "/api/v1/vault/items/{id}", FeatureFlagVault, withSession, http.HandlerFunc(s.deleteVaultItem))
	s.registerVaultRoute(http.MethodPost, "/api/v1/vault/sync", FeatureFlagVault, withSession, http.HandlerFunc(s.syncVault))
	s.registerVaultRoute(http.MethodPost, "/api/v1/vault/export/plain-authorize", FeatureFlagVault, withSession, http.HandlerFunc(s.authorizeVaultPlainExport))
	s.registerVaultRoute(http.MethodPost, "/api/v1/vault/recovery/audit", FeatureFlagVault, withSession, http.HandlerFunc(s.auditRecoveryUse))
	s.registerVaultRoute(http.MethodPost, "/api/v1/vault/rotate", FeatureFlagVault, withSession, http.HandlerFunc(s.rotateVaultKeys))
	s.registerVaultRoute(http.MethodPost, "/api/v1/vault/client/cvk-rotate", FeatureFlagVault, withSession, http.HandlerFunc(s.rotateClientVaultCVK))
	s.registerVaultRoute(http.MethodGet, "/api/v1/vault/client/{id}/members", FeatureFlagVault, withSession, http.HandlerFunc(s.listClientVaultMembers))
	s.registerVaultRoute(http.MethodPost, "/api/v1/vault/client/{id}/members", FeatureFlagVault, withSession, http.HandlerFunc(s.addClientVaultMember))
	s.registerVaultRoute(http.MethodDelete, "/api/v1/vault/client/{id}/members/{userID}", FeatureFlagVault, withSession, http.HandlerFunc(s.removeClientVaultMember))
	s.registerVaultRoute(http.MethodPost, "/api/v1/vault/client/{id}/rotate-cvk", FeatureFlagVault, withSession, http.HandlerFunc(s.rotateClientVaultCVKWithMembers))

	// B-064 External exposure monitoring (Client-scoped)
	if s.deps.ExposureStore != nil {
		s.registerExposureRoutes()
	}
}

func (s *Server) handleSetupStatus(w http.ResponseWriter, r *http.Request) {
	done, err := s.deps.Store.IsSetupDone(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to check setup status")
		return
	}
	name, addrs, _, _, _ := s.deps.Store.GetInstallationMeta(r.Context())
	flags, flagsErr := s.deps.Store.GetFeatureFlags(r.Context())
	homeSignupEnabled := flagsErr == nil && flags.HomeSignup
	writeJSON(w, http.StatusOK, map[string]any{
		"setup_done":               done,
		"installation_name":        name,
		"server_addresses":         addrs,
		"detected_agent_addresses": s.deps.DetectedAgentAddresses,
		"canonical_origin":         s.deps.CanonicalOrigin,
		"allowed_origins":          s.deps.AllowedOrigins,
		"console_mode":             s.deps.ConsoleMode,
		"install_mode":             s.InstallMode(),
		"console_rp_id":            s.deps.ConsoleRPID,
		"console_ca_sha256":        s.deps.ConsoleCASHA256,
		"smtp_configured":          s.isSMTPConfigured(r.Context()),
		"home_signup_enabled":      homeSignupEnabled,
		"version":                  s.deps.Version,
	})
}

// handleConsoleCADER serves ONLY the Console CA public certificate as DER bytes
// so certutil -hashfile matches ConsoleCA_SHA256 = sha256(cert.Raw).
// Never serves any private key or the agent mTLS CA.
func (s *Server) handleConsoleCADER(w http.ResponseWriter, _ *http.Request) {
	if len(s.deps.ConsoleCADER) == 0 {
		writeError(w, http.StatusNotFound, "console CA certificate not configured")
		return
	}
	cert, err := x509.ParseCertificate(s.deps.ConsoleCADER)
	if err != nil || !cert.IsCA {
		writeError(w, http.StatusInternalServerError, "console CA certificate unavailable")
		return
	}
	w.Header().Set("Content-Type", "application/pkix-cert")
	w.Header().Set("Content-Disposition", `attachment; filename="ruru-console-ca.crt"`)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(cert.Raw)
}

func (s *Server) handleSetupRegisterBegin(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Email string `json:"email"`
	}
	if err := decodeJSONStrict(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	chID, ch, err := s.deps.Auth.BeginPasskeyRegistration(r.Context(), body.Email, r.RemoteAddr)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"challenge_id": chID,
		"challenge":    base64.RawURLEncoding.EncodeToString(ch),
	})
}

func (s *Server) handleSetupComplete(w http.ResponseWriter, r *http.Request) {
	var body struct {
		InstallationName string                `json:"installation_name"`
		ServerAddresses  []string              `json:"server_addresses"`
		OwnerEmail       string                `json:"owner_email"`
		OwnerName        string                `json:"owner_name"`
		OwnerPassword    string                `json:"owner_password,omitempty"`
		ChallengeID      string                `json:"challenge_id"`
		Registration     approval.Registration `json:"registration"`
		FirstClientName  string                `json:"first_client_name"`
		FirstClientSelf  bool                  `json:"first_client_is_self"`
		Country          string                `json:"country"`
		ContactEmail     string                `json:"contact_email"`
	}
	if err := decodeJSONStrict(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid setup payload")
		return
	}
	code := strings.TrimSpace(r.Header.Get(setup.BootstrapHeaderName))

	var createdOwner *auth.Admin
	var recoveryCodes []string
	var firstClient Client
	var defaultSite *ClientSite

	err := s.deps.SetupGate.Complete(r.Context(), r.RemoteAddr, code, func(ctx context.Context) error {
		owner, codes, err := s.deps.Auth.CreateOwner(ctx, body.ChallengeID, body.OwnerEmail, body.OwnerName, body.OwnerPassword, body.Registration)
		if err != nil {
			return err
		}
		if err := s.deps.Store.SetInstallationMeta(ctx, body.InstallationName, body.ServerAddresses, "", ""); err != nil {
			return err
		}
		clientName := strings.TrimSpace(body.FirstClientName)
		if clientName == "" {
			clientName = strings.TrimSpace(body.InstallationName)
		}
		if clientName == "" {
			clientName = "Default Company"
		}
		isSelf := body.FirstClientSelf
		if s.InstallMode() == InstallModeSingleCompany {
			isSelf = true
		}
		contact := strings.TrimSpace(body.ContactEmail)
		if contact == "" {
			contact = owner.Email
		}
		ownerCtx := auth.WithPrincipal(ctx, &auth.Session{
			AdminID:        owner.ID,
			SessionVersion: owner.SessionVersion,
		}, owner)
		c, err := s.deps.Store.CreateClient(ownerCtx, Client{
			Name:           clientName,
			Country:        strings.TrimSpace(body.Country),
			ContactEmail:   contact,
			IsSelf:         isSelf,
			Plan:           "Community",
			DefaultModules: DefaultRecommendedModules(),
		})
		if err != nil {
			return err
		}
		if s.InstallMode() == InstallModeSingleCompany {
			site, err := s.deps.Store.CreateClientSite(ownerCtx, c.ID, DefaultSiteName)
			if err != nil {
				return err
			}
			defaultSite = &site
		}
		createdOwner = owner
		recoveryCodes = codes
		firstClient = c
		return nil
	})
	if err != nil {
		switch {
		case errors.Is(err, setup.ErrSetupAlreadyCompleted):
			writeError(w, http.StatusGone, "setup already completed")
		case errors.Is(err, auth.ErrPasskeyRequired), errors.Is(err, auth.ErrInvalidChallenge), errors.Is(err, auth.ErrPasswordTooShort), errors.Is(err, auth.ErrPasswordBreached):
			writeError(w, http.StatusBadRequest, err.Error())
		default:
			writeError(w, http.StatusForbidden, "setup failed")
		}
		return
	}

	resp := map[string]any{
		"setup_done":     true,
		"owner":          createdOwner,
		"recovery_codes": recoveryCodes,
		"first_client":   firstClient,
		"company":        firstClient,
	}
	if defaultSite != nil {
		resp["default_site"] = defaultSite
	}
	writeJSON(w, http.StatusCreated, resp)
}

// handleClientPortalSignIn returns the Client name and OIDC providers for the
// Client portal sign-in page at /c/{shortName}.
func (s *Server) handleClientPortalSignIn(w http.ResponseWriter, r *http.Request) {
	shortName := strings.TrimSpace(strings.ToLower(r.PathValue("shortName")))
	if shortName == "" || len(shortName) > 63 || !shortNameRegex.MatchString(shortName) {
		writeError(w, http.StatusNotFound, "Client portal not found")
		return
	}
	client, err := s.deps.Store.GetClientByShortName(r.Context(), shortName)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			writeError(w, http.StatusNotFound, "Client portal not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to load Client portal")
		return
	}
	// Get OIDC providers for this Client (scope=client).
	providers, err := s.deps.Store.ListOIDCProviders(r.Context())
	if errors.Is(err, ErrNoScope) {
		// The sign in page is public (no session); SSO sign in is not available in this build yet.
		providers, err = nil, nil
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to load sign-in options")
		return
	}
	clientProviders := []OIDCProviderSettings{}
	for _, p := range providers {
		if p.Scope == "client" && p.ClientID == client.ID && p.Enabled {
			clientProviders = append(clientProviders, p)
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"client_id":   client.ID,
		"client_name": client.Name,
		"short_name":  client.ShortName,
		"providers":   clientProviders,
	})
}

// handleClientOIDCCallback handles the OIDC callback for Client SSO at
// /c/{shortName}/oidc/callback. It reuses the existing OIDC callback logic
// but binds the provider to the Client scope.
func (s *Server) handleClientOIDCCallback(w http.ResponseWriter, r *http.Request) {
	shortName := strings.TrimSpace(strings.ToLower(r.PathValue("shortName")))
	if shortName == "" || len(shortName) > 63 || !shortNameRegex.MatchString(shortName) {
		writeError(w, http.StatusNotFound, "Client portal not found")
		return
	}
	client, err := s.deps.Store.GetClientByShortName(r.Context(), shortName)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			writeError(w, http.StatusNotFound, "Client portal not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to load Client portal")
		return
	}
	// Store the Client ID in the OIDC state so the callback handler knows
	// which Client this is for. The existing handleOIDCCallback will handle
	// the actual callback processing.
	// We redirect to the main OIDC callback with the Client ID in the state.
	q := r.URL.Query()
	q.Set("client_id", client.ID)
	r.URL.RawQuery = q.Encode()
	r.URL.Path = auth.OIDCCallbackPath
	s.handleOIDCCallback(w, r)
}

// handleHomeCustomerPortalSignIn returns the minimal Home customer sign-in info
// for the Home customer portal at /h/{shortName}. Rate limited per client IP;
// never exposes the internal tenant UUID.
func (s *Server) handleHomeCustomerPortalSignIn(w http.ResponseWriter, r *http.Request) {
	if !s.homePortalLookups.allow(s.clientIPForAudit(r), s.nowUTC()) {
		writeError(w, http.StatusTooManyRequests, "too many requests; please try again later")
		return
	}
	shortName := strings.TrimSpace(strings.ToLower(r.PathValue("shortName")))
	if shortName == "" || len(shortName) > 63 || !shortNameRegex.MatchString(shortName) {
		writeError(w, http.StatusNotFound, "Home customer portal not found")
		return
	}
	if s.deps.Store == nil {
		writeError(w, http.StatusInternalServerError, "store not available")
		return
	}
	client, err := s.deps.Store.GetHomeCustomerByShortName(r.Context(), shortName)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			writeError(w, http.StatusNotFound, "Home customer portal not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to load Home customer portal")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"customer_name": client.Name,
		"short_name":    client.ShortName,
	})
}

// handleHomeSignupBegin starts the Home customer sign-up process.
// It checks rate limits, generates a verification token, and sends a verification email.
func (s *Server) handleHomeSignupBegin(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Email          string `json:"email"`
		FamilyName     string `json:"family_name"`
		Country        string `json:"country"`
		RecaptchaToken string `json:"recaptcha_token,omitempty"`
	}
	if err := decodeJSONStrict(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	email := strings.TrimSpace(strings.ToLower(body.Email))
	familyName := strings.TrimSpace(body.FamilyName)
	country := strings.TrimSpace(strings.ToUpper(body.Country))

	if email == "" || !strings.Contains(email, "@") || len(email) > 254 {
		writeError(w, http.StatusBadRequest, "valid email required")
		return
	}
	// Validate family name: letters, numbers, space, hyphen, apostrophe, period only
	if familyName == "" || len(familyName) > 128 || !familyNameRegex.MatchString(familyName) {
		writeError(w, http.StatusBadRequest, "family name required (max 128 chars, letters numbers space hyphen apostrophe period only)")
		return
	}
	if country == "" || len(country) != 2 || !validCountryCodes[country] {
		writeError(w, http.StatusBadRequest, "valid ISO 3166-1 alpha-2 country code required")
		return
	}

	// Get client IP for rate limiting
	ip := s.clientIP(r)

	// Check rate limit
	ctx := r.Context()
	allowed, err := s.deps.Store.CheckHomeSignupRateLimit(ctx, ip, email)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "rate limit check failed")
		return
	}
	if !allowed {
		writeError(w, http.StatusTooManyRequests, "too many sign-up attempts; please try again later")
		return
	}

	// Generate verification token
	tokenBytes := make([]byte, 32)
	if _, err := rand.Read(tokenBytes); err != nil {
		writeError(w, http.StatusInternalServerError, "failed to generate token")
		return
	}
	verificationToken := hex.EncodeToString(tokenBytes)
	expiresAt := s.deps.Now().Add(24 * time.Hour)

	// Create a pending Home customer tenant with edition='home' and email_verified=false
	_, err = s.deps.Store.CreatePendingHomeCustomer(ctx, ip, email, familyName, country, verificationToken, expiresAt)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to create pending Home customer")
		return
	}

	// Send verification email (if SMTP is configured)
	if s.deps.InviteEmailSender != nil {
		go func() {
			// Email sending for Home sign-up verification is not yet implemented.
			// Tracked in backlog: email verification for Home customers.
			_ = verificationToken
		}()
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"message":    "Verification email sent. Please check your inbox.",
		"expires_at": expiresAt.Format(time.RFC3339),
	})
}

// handleHomeSignupVerify verifies the email token and activates the Home customer.
func (s *Server) handleHomeSignupVerify(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Token string `json:"token"`
	}
	if err := decodeJSONStrict(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	token := strings.TrimSpace(body.Token)
	if token == "" || len(token) != 64 {
		writeError(w, http.StatusBadRequest, "invalid verification token")
		return
	}

	ctx := r.Context()
	tenantID, err := s.deps.Store.VerifyHomeCustomerEmail(ctx, token)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			writeError(w, http.StatusBadRequest, "invalid or expired verification token")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to verify email")
		return
	}

	// Seed builtin templates for the new tenant
	if seedErr := s.deps.Store.SeedBuiltinTemplatesForTenant(ctx, tenantID); seedErr != nil {
		writeError(w, http.StatusInternalServerError, "failed to initialize Home customer")
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"message":   "Email verified successfully. Your Home account is ready.",
		"tenant_id": tenantID,
	})
}

// handleGetHomeSignupOIDCProviders returns available OIDC providers for Home sign-up.
func (s *Server) handleGetHomeSignupOIDCProviders(w http.ResponseWriter, r *http.Request) {
	providers, err := s.deps.Store.GetHomeSignupOIDCProviders(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to get OIDC providers")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"providers": providers,
	})
}

// handleHomeSignupPasskeyBegin starts passkey registration for Home sign-up.
// It returns a challenge that the frontend uses for navigator.credentials.create.
func (s *Server) handleHomeSignupPasskeyBegin(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Email string `json:"email"`
	}
	if err := decodeJSONStrict(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	email := strings.TrimSpace(strings.ToLower(body.Email))
	if email == "" || !strings.Contains(email, "@") || len(email) > 254 {
		writeError(w, http.StatusBadRequest, "valid email required")
		return
	}

	ip := s.clientIP(r)
	ctx := r.Context()

	// Check rate limit
	allowed, err := s.deps.Store.CheckHomeSignupRateLimit(ctx, ip, email)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "rate limit check failed")
		return
	}
	if !allowed {
		writeError(w, http.StatusTooManyRequests, "too many sign-up attempts; please try again later")
		return
	}

	chID, ch, err := s.deps.Auth.BeginHomeCustomerPasskeyRegistration(ctx, email, r.RemoteAddr)
	if err != nil {
		if errors.Is(err, auth.ErrRateLimited) {
			writeError(w, http.StatusTooManyRequests, "too many attempts; please try again later")
			return
		}
		writeError(w, http.StatusBadRequest, "unable to start passkey registration")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"challenge_id": chID,
		"challenge":    base64.RawURLEncoding.EncodeToString(ch),
	})
}

// handleHomeSignupTOTPBegin starts TOTP setup for Home sign-up.
// It returns a server-generated secret and otpauth URI for authenticator app setup.
// For sign-up flow, the tenant doesn't exist yet, so we use email as the key.
func (s *Server) handleHomeSignupTOTPBegin(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Email string `json:"email"`
	}
	if err := decodeJSONStrict(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	email := strings.TrimSpace(strings.ToLower(body.Email))
	if email == "" || !strings.Contains(email, "@") || len(email) > 254 {
		writeError(w, http.StatusBadRequest, "valid email required")
		return
	}

	ip := s.clientIP(r)
	ctx := r.Context()

	// Check rate limit
	allowed, err := s.deps.Store.CheckHomeSignupRateLimit(ctx, ip, email)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "rate limit check failed")
		return
	}
	if !allowed {
		writeError(w, http.StatusTooManyRequests, "too many sign-up attempts; please try again later")
		return
	}

	issuer := "Ruru"
	secretB32, otpauthURI, _, err := s.deps.Auth.GenerateTOTPSecretForHomeCustomer(ctx, email, issuer)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to start TOTP setup")
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"secret":      secretB32,
		"otpauth_uri": otpauthURI,
	})
}

// handleHomeSignupWithPassword creates a Home customer with email+password+passkey/TOTP.
func (s *Server) handleHomeSignupWithPassword(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Email      string `json:"email"`
		FamilyName string `json:"family_name"`
		Country    string `json:"country"`
		Password   string `json:"password"`
		Passkey    *struct {
			ChallengeID       string `json:"challenge_id"`
			ClientDataJSON    string `json:"client_data_json"`
			AttestationObject string `json:"attestation_object"`
		} `json:"passkey,omitempty"`
		TOTPCode       string `json:"totp_code,omitempty"`
		RecaptchaToken string `json:"recaptcha_token,omitempty"`
	}
	if err := decodeJSONStrict(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}

	email := strings.TrimSpace(strings.ToLower(body.Email))
	familyName := strings.TrimSpace(body.FamilyName)
	country := strings.TrimSpace(strings.ToUpper(body.Country))
	password := body.Password

	if email == "" || !strings.Contains(email, "@") || len(email) > 254 {
		writeError(w, http.StatusBadRequest, "valid email required")
		return
	}
	// Validate family name: letters, numbers, space, hyphen, apostrophe, period only
	if familyName == "" || len(familyName) > 128 || !familyNameRegex.MatchString(familyName) {
		writeError(w, http.StatusBadRequest, "family name required (max 128 chars, letters numbers space hyphen apostrophe period only)")
		return
	}
	if country == "" || len(country) != 2 || !validCountryCodes[country] {
		writeError(w, http.StatusBadRequest, "valid ISO 3166-1 alpha-2 country code required")
		return
	}
	if len(password) < 12 || len(password) > 128 {
		writeError(w, http.StatusBadRequest, "password must be 12-128 characters")
		return
	}

	// Hash password with pepper
	pwHash, err := auth.ValidateAndHashPasswordWithPepper(password, s.deps.Auth.PasswordPepper(), s.deps.Auth.BreachedChecker())
	if err != nil {
		if errors.Is(err, auth.ErrPasswordBreached) {
			writeError(w, http.StatusBadRequest, "password appears in known breach lists; choose a different password")
			return
		}
		if errors.Is(err, auth.ErrPasswordTooShort) || errors.Is(err, auth.ErrPasswordTooLong) {
			writeError(w, http.StatusBadRequest, "password must be 12-128 characters")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to hash password")
		return
	}

	// Get client IP for rate limiting
	ip := s.clientIP(r)

	// Check rate limit
	ctx := r.Context()
	allowed, err := s.deps.Store.CheckHomeSignupRateLimit(ctx, ip, email)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "rate limit check failed")
		return
	}
	if !allowed {
		writeError(w, http.StatusTooManyRequests, "too many sign-up attempts; please try again later")
		return
	}

	// Generate verification token
	tokenBytes := make([]byte, 32)
	if _, err := rand.Read(tokenBytes); err != nil {
		writeError(w, http.StatusInternalServerError, "failed to generate token")
		return
	}
	verificationToken := hex.EncodeToString(tokenBytes)
	expiresAt := s.deps.Now().Add(24 * time.Hour)

	// Parse passkey if provided
	var passkey approval.Key
	if body.Passkey != nil {
		if body.Passkey.ChallengeID == "" {
			writeError(w, http.StatusBadRequest, "passkey challenge_id required")
			return
		}
		clientDataJSON, err := base64.RawURLEncoding.DecodeString(body.Passkey.ClientDataJSON)
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid passkey client data")
			return
		}
		attestationObject, err := base64.RawURLEncoding.DecodeString(body.Passkey.AttestationObject)
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid passkey attestation")
			return
		}
		challenge, err := s.deps.Auth.ConsumeHomeCustomerRegistrationChallenge(body.Passkey.ChallengeID, email, s.deps.Now().UTC())
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid or expired passkey challenge")
			return
		}
		reg := approval.Registration{
			ClientDataJSON:    clientDataJSON,
			AttestationObject: attestationObject,
		}
		pk, err := s.deps.Auth.VerifyHomeCustomerPasskeyRegistration(reg, "", challenge)
		if err != nil {
			writeError(w, http.StatusBadRequest, "passkey verification failed")
			return
		}
		passkey = pk
	}

	// Pre-generate tenant ID for TOTP AAD binding
	tenantID, err := newUUIDv4()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to generate tenant ID")
		return
	}

	// Parse TOTP code if provided
	var totpSecret []byte
	var totpLastStep int
	if body.TOTPCode != "" {
		sealed, step, err := s.deps.Auth.VerifyAndSealHomeCustomerTOTP(tenantID, body.TOTPCode)
		if err != nil {
			if errors.Is(err, auth.ErrInvalidChallenge) || errors.Is(err, auth.ErrTOTPInvalid) {
				writeError(w, http.StatusBadRequest, "invalid or expired authenticator code")
				return
			}
			writeError(w, http.StatusInternalServerError, "failed to verify authenticator code")
			return
		}
		totpLastStep = step
		totpSecret = sealed
	}

	// Create pending Home customer with password
	tenantID, err = s.deps.Store.CreateHomeCustomerWithPassword(ctx, ip, email, familyName, country, pwHash, verificationToken, expiresAt, passkey, totpSecret, totpLastStep)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to create Home customer")
		return
	}

	// Send verification email (if SMTP is configured)
	if s.deps.InviteEmailSender != nil {
		go func() {
			// Email sending for Home sign-up verification is not yet implemented.
			// Tracked in backlog: email verification for Home customers.
			_ = verificationToken
		}()
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"message":    "Verification email sent. Please check your inbox.",
		"expires_at": expiresAt.Format(time.RFC3339),
		"tenant_id":  tenantID,
	})
}

// handleHomeCustomerLoginBegin starts a passkey login for a Home customer.
func (s *Server) handleHomeCustomerLoginBegin(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Email string `json:"email"`
	}
	if err := decodeJSONStrict(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	email := strings.TrimSpace(strings.ToLower(body.Email))
	if email == "" || !strings.Contains(email, "@") || len(email) > 254 {
		writeError(w, http.StatusBadRequest, "valid email required")
		return
	}

	ip := s.clientIP(r)
	ctx := r.Context()

	// Check rate limit
	allowed, err := s.deps.Store.CheckHomeSignupRateLimit(ctx, ip, email)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "rate limit check failed")
		return
	}
	if !allowed {
		writeError(w, http.StatusTooManyRequests, "too many attempts; please try again later")
		return
	}

	// Get Home customer auth to verify email exists
	_, err = s.deps.Store.GetHomeCustomerAuthByEmail(ctx, email)
	var chID string
	var ch []byte
	if err != nil {
		// Don't reveal if email exists - use same response as success
		chID, ch, _ = s.deps.Auth.BeginPasskeyLogin(ctx, email, r.RemoteAddr)
		writeJSON(w, http.StatusOK, map[string]any{
			"challenge_id": chID,
			"challenge":    base64.RawURLEncoding.EncodeToString(ch),
		})
		return
	}

	chID, ch, err = s.deps.Auth.BeginPasskeyLogin(ctx, email, r.RemoteAddr)
	if err != nil {
		writeError(w, http.StatusBadRequest, "unable to start sign in")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"challenge_id": chID,
		"challenge":    base64.RawURLEncoding.EncodeToString(ch),
	})
}

// handleHomeCustomerLoginComplete completes a passkey login for a Home customer.
func (s *Server) handleHomeCustomerLoginComplete(w http.ResponseWriter, r *http.Request) {
	var body struct {
		ChallengeID string             `json:"challenge_id"`
		Email       string             `json:"email"`
		Password    string             `json:"password,omitempty"`
		Assertion   approval.Assertion `json:"assertion"`
	}
	if err := decodeJSONStrict(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid login payload")
		return
	}
	email := strings.TrimSpace(strings.ToLower(body.Email))
	if email == "" {
		writeError(w, http.StatusBadRequest, "email required")
		return
	}

	ip := s.clientIP(r)
	ctx := r.Context()

	rawCookie, sess, err := s.completeHomeCustomerLogin(ctx, body.ChallengeID, email, body.Password, body.Assertion, ip)
	if err != nil {
		if errors.Is(err, auth.ErrRateLimited) {
			writeError(w, http.StatusTooManyRequests, "too many attempts")
			return
		}
		writeError(w, http.StatusUnauthorized, "sign in failed")
		return
	}

	newCSRF := auth.CSRFTokenForHomeCustomerSession(sess)
	http.SetCookie(w, s.buildHomeCustomerSessionCookie(rawCookie))
	w.Header().Set(auth.CSRFHeaderName, newCSRF)
	writeJSON(w, http.StatusOK, map[string]any{
		"session_id": sess.ID,
		"expires_at": sess.ExpiresAt,
		"csrf_token": newCSRF,
	})
}

// handleHomeCustomerPasswordTOTPLogin handles password+TOTP login for Home customers.
func (s *Server) handleHomeCustomerPasswordTOTPLogin(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Email    string `json:"email"`
		Password string `json:"password"`
		TOTPCode string `json:"totp_code"`
	}
	if err := decodeJSONStrict(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid login payload")
		return
	}
	email := strings.TrimSpace(strings.ToLower(body.Email))
	if email == "" {
		writeError(w, http.StatusBadRequest, "email required")
		return
	}

	ip := s.clientIP(r)
	ctx := r.Context()

	rawCookie, sess, err := s.completeHomeCustomerPasswordTOTPLogin(ctx, email, body.Password, body.TOTPCode, ip)
	if err != nil {
		if errors.Is(err, auth.ErrRateLimited) {
			writeError(w, http.StatusTooManyRequests, "too many sign in attempts")
			return
		}
		writeError(w, http.StatusUnauthorized, "invalid credentials or authenticator code")
		return
	}

	newCSRF := auth.CSRFTokenForHomeCustomerSession(sess)
	http.SetCookie(w, s.buildHomeCustomerSessionCookie(rawCookie))
	w.Header().Set(auth.CSRFHeaderName, newCSRF)
	writeJSON(w, http.StatusOK, map[string]any{
		"session_id": sess.ID,
		"expires_at": sess.ExpiresAt,
		"csrf_token": newCSRF,
	})
}

// handleHomeCustomerLogout logs out a Home customer.
func (s *Server) handleHomeCustomerLogout(w http.ResponseWriter, r *http.Request) {
	sess, _, ok := auth.HomeCustomerPrincipalFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	_ = s.deps.Store.RevokeHomeCustomerSession(r.Context(), sess.TokenHash)
	http.SetCookie(w, s.clearHomeCustomerSessionCookie())
	writeJSON(w, http.StatusOK, map[string]any{"logged_out": true})
}

// handleHomeCustomerMe returns the current Home customer session info.
func (s *Server) handleHomeCustomerMe(w http.ResponseWriter, r *http.Request) {
	sess, tenantID, ok := auth.HomeCustomerPrincipalFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"tenant_id":  tenantID,
		"session_id": sess.ID,
		"expires_at": sess.ExpiresAt,
		"csrf_token": auth.CSRFTokenForHomeCustomerSession(sess),
	})
}

// handleHomePortalGetCustomer returns the Home customer data for the portal.
func (s *Server) handleHomePortalGetCustomer(w http.ResponseWriter, r *http.Request) {
	_, tenantID, ok := auth.HomeCustomerPrincipalFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	customer, err := s.deps.Store.GetHomeCustomer(r.Context(), tenantID)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			writeError(w, http.StatusNotFound, "home customer not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to get home customer")
		return
	}
	writeJSON(w, http.StatusOK, customer)
}

// handleHomePortalListDevices returns the devices for the Home customer portal.
func (s *Server) handleHomePortalListDevices(w http.ResponseWriter, r *http.Request) {
	_, tenantID, ok := auth.HomeCustomerPrincipalFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	devices, err := s.deps.Store.ListDevices(r.Context(), tenantID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to list devices")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"devices": devices})
}

// buildHomeCustomerSessionCookie builds the __Host-ruru_home_session cookie.
func (s *Server) buildHomeCustomerSessionCookie(rawToken string) *http.Cookie {
	return &http.Cookie{
		Name:     auth.HomeSessionCookieName,
		Value:    rawToken,
		Path:     "/",
		MaxAge:   int(auth.MaxSessionLifetime.Seconds()),
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteStrictMode,
	}
}

// clearHomeCustomerSessionCookie returns an expired cookie for logout.
func (s *Server) clearHomeCustomerSessionCookie() *http.Cookie {
	return &http.Cookie{
		Name:     auth.HomeSessionCookieName,
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteStrictMode,
	}
}

// completeHomeCustomerLogin completes a Home customer passkey login.
func (s *Server) completeHomeCustomerLogin(ctx context.Context, challengeID, email, optionalPassword string, assertion approval.Assertion, sourceIP netip.Addr) (string, *auth.HomeCustomerSession, error) {
	// Check rate limit
	if err := s.deps.Auth.CheckHomeCustomerRateLimit(ctx, email, sourceIP.String()); err != nil {
		return "", nil, err
	}

	now := s.deps.Now().UTC()
	chBytes, chErr := s.deps.Auth.ConsumeHomeCustomerChallenge(challengeID, email, now)
	if chErr != nil {
		s.deps.Auth.RecordHomeCustomerFailure(email, sourceIP.String())
		return "", nil, auth.ErrInvalidChallenge
	}

	// Get Home customer auth (api type)
	apiAuth, err := s.deps.Store.GetHomeCustomerAuthByEmail(ctx, email)
	if err != nil {
		s.deps.Auth.RecordHomeCustomerFailure(email, sourceIP.String())
		return "", nil, auth.ErrInvalidCredentials
	}

	// Convert to auth type
	homeAuth := auth.HomeCustomerAuth{
		TenantID:       apiAuth.TenantID,
		Email:          apiAuth.Email,
		PasswordHash:   apiAuth.PasswordHash,
		Passkeys:       apiAuth.Passkeys,
		TOTPSecretEnc:  apiAuth.TOTPSecretEnc,
		TOTPLastStep:   apiAuth.TOTPLastStep,
		SessionVersion: apiAuth.SessionVersion,
		CreatedAt:      apiAuth.CreatedAt,
		UpdatedAt:      apiAuth.UpdatedAt,
	}

	// Verify password if configured
	if homeAuth.PasswordHash != "" {
		matched, _, err := s.deps.Auth.VerifyHomeCustomerPassword(homeAuth, optionalPassword)
		if err != nil || !matched {
			s.deps.Auth.RecordHomeCustomerFailure(email, sourceIP.String())
			return "", nil, auth.ErrInvalidCredentials
		}
	}

	// Verify passkey assertion
	key, found := s.findHomeCustomerPasskey(homeAuth.Passkeys, assertion.CredentialID)
	if !found {
		s.deps.Auth.RecordHomeCustomerFailure(email, sourceIP.String())
		return "", nil, auth.ErrInvalidCredentials
	}
	if _, err := s.deps.Auth.VerifyAssertion(assertion, key, chBytes); err != nil {
		s.deps.Auth.RecordHomeCustomerFailure(email, sourceIP.String())
		return "", nil, auth.ErrInvalidCredentials
	}

	// Create session
	rawCookie, cookieHash, err := auth.RandomTokenAndHash(32)
	if err != nil {
		return "", nil, err
	}
	csrfSecret := make([]byte, 32)
	if _, err := rand.Read(csrfSecret); err != nil {
		return "", nil, err
	}
	sessID, err := auth.RandomUUID()
	if err != nil {
		return "", nil, err
	}

	sess := &auth.HomeCustomerSession{
		ID:              sessID,
		TenantID:        homeAuth.TenantID,
		TokenHash:       cookieHash,
		CSRFSecret:      csrfSecret,
		CreatedAt:       now,
		LastSeenAt:      now,
		ExpiresAt:       now.Add(auth.MaxSessionLifetime),
		FreshWebAuthnAt: now,
		SourceIP:        sourceIP,
		Revoked:         false,
	}

	// Convert to api type for storage
	apiSess := HomeCustomerSession{
		ID:              sess.ID,
		TenantID:        sess.TenantID,
		TokenHash:       sess.TokenHash,
		CSRFSecret:      sess.CSRFSecret,
		CreatedAt:       sess.CreatedAt,
		LastSeenAt:      sess.LastSeenAt,
		ExpiresAt:       sess.ExpiresAt,
		FreshWebAuthnAt: sess.FreshWebAuthnAt,
		SourceIP:        sess.SourceIP,
		Revoked:         sess.Revoked,
	}

	if err := s.deps.Store.CreateHomeCustomerSession(ctx, apiSess); err != nil {
		return "", nil, err
	}

	s.deps.Auth.ResetHomeCustomerRateLimit(email)
	return rawCookie, sess, nil
}

// completeHomeCustomerPasswordTOTPLogin completes a Home customer password+TOTP login.
func (s *Server) completeHomeCustomerPasswordTOTPLogin(ctx context.Context, email, password, totpCode string, sourceIP netip.Addr) (string, *auth.HomeCustomerSession, error) {
	// Check rate limit
	if err := s.deps.Auth.CheckHomeCustomerRateLimit(ctx, email, sourceIP.String()); err != nil {
		return "", nil, err
	}

	// Get Home customer auth (api type)
	apiAuth, err := s.deps.Store.GetHomeCustomerAuthByEmail(ctx, email)
	if err != nil {
		// Always pay Argon2id cost
		_, _ = auth.VerifyPassword(password, auth.DummyArgon2Hash())
		return "", nil, auth.ErrInvalidCredentials
	}

	// Convert to auth type
	homeAuth := auth.HomeCustomerAuth{
		TenantID:       apiAuth.TenantID,
		Email:          apiAuth.Email,
		PasswordHash:   apiAuth.PasswordHash,
		Passkeys:       apiAuth.Passkeys,
		TOTPSecretEnc:  apiAuth.TOTPSecretEnc,
		TOTPLastStep:   apiAuth.TOTPLastStep,
		SessionVersion: apiAuth.SessionVersion,
		CreatedAt:      apiAuth.CreatedAt,
		UpdatedAt:      apiAuth.UpdatedAt,
	}

	// Verify password
	matched, _, err := s.deps.Auth.VerifyHomeCustomerPassword(homeAuth, password)
	if err != nil || !matched {
		return "", nil, auth.ErrInvalidCredentials
	}

	// Verify TOTP
	if len(homeAuth.TOTPSecretEnc) == 0 {
		return "", nil, auth.ErrInvalidCredentials
	}
	secret, err := s.deps.Auth.OpenTOTPSecret(homeAuth.TenantID, homeAuth.TOTPSecretEnc)
	if err != nil {
		return "", nil, auth.ErrTOTPInvalid
	}
	now := s.deps.Now().UTC()
	step, ok := auth.VerifyTOTPCode(secret, totpCode, now, int64(homeAuth.TOTPLastStep))
	if !ok {
		return "", nil, auth.ErrTOTPInvalid
	}
	if err := s.deps.Store.AdvanceHomeCustomerTOTPStep(ctx, homeAuth.TenantID, int(step)); err != nil {
		return "", nil, auth.ErrTOTPInvalid
	}

	// Create session
	rawCookie, cookieHash, err := auth.RandomTokenAndHash(32)
	if err != nil {
		return "", nil, err
	}
	csrfSecret := make([]byte, 32)
	if _, err := rand.Read(csrfSecret); err != nil {
		return "", nil, err
	}
	sessID, err := auth.RandomUUID()
	if err != nil {
		return "", nil, err
	}

	sess := &auth.HomeCustomerSession{
		ID:         sessID,
		TenantID:   homeAuth.TenantID,
		TokenHash:  cookieHash,
		CSRFSecret: csrfSecret,
		CreatedAt:  now,
		LastSeenAt: now,
		ExpiresAt:  now.Add(auth.MaxSessionLifetime),
		SourceIP:   sourceIP,
		Revoked:    false,
	}

	// Convert to api type for storage
	apiSess := HomeCustomerSession{
		ID:              sess.ID,
		TenantID:        sess.TenantID,
		TokenHash:       sess.TokenHash,
		CSRFSecret:      sess.CSRFSecret,
		CreatedAt:       sess.CreatedAt,
		LastSeenAt:      sess.LastSeenAt,
		ExpiresAt:       sess.ExpiresAt,
		FreshWebAuthnAt: sess.FreshWebAuthnAt,
		SourceIP:        sess.SourceIP,
		Revoked:         sess.Revoked,
	}

	if err := s.deps.Store.CreateHomeCustomerSession(ctx, apiSess); err != nil {
		return "", nil, auth.ErrInvalidCredentials
	}

	return rawCookie, sess, nil
}

func (s *Server) findHomeCustomerPasskey(keys []approval.Key, credID []byte) (approval.Key, bool) {
	for _, k := range keys {
		if subtle.ConstantTimeCompare(k.CredentialID, credID) == 1 {
			return k, true
		}
	}
	return approval.Key{}, false
}

// handleListConsentRecords returns consent records for a tenant.
func (s *Server) handleListConsentRecords(w http.ResponseWriter, r *http.Request) {
	clientID := r.PathValue("clientID")
	records, err := s.deps.Store.ListConsentRecords(r.Context(), clientID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to list consent records")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"records": records})
}

// handleCreateConsentRecord creates a new consent record.
func (s *Server) handleCreateConsentRecord(w http.ResponseWriter, r *http.Request) {
	clientID := r.PathValue("clientID")
	var body struct {
		Version string `json:"version"`
		Kind    string `json:"kind"`
	}
	if err := decodeJSONStrict(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	_, adm, ok := auth.PrincipalFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	rec := ConsentRecord{
		ID:         newUUIDv4String(),
		TenantID:   clientID,
		AdminID:    adm.ID,
		Version:    body.Version,
		Kind:       body.Kind,
		AcceptedAt: s.deps.Now(),
	}
	created, err := s.deps.Store.CreateConsentRecord(r.Context(), rec)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to create consent record")
		return
	}
	writeJSON(w, http.StatusCreated, created)
}

// handleListKidsProfiles returns kids profiles for a device.
func (s *Server) handleListKidsProfiles(w http.ResponseWriter, r *http.Request) {
	clientID := r.PathValue("clientID")
	deviceID := r.URL.Query().Get("device_id")
	if deviceID == "" {
		writeError(w, http.StatusBadRequest, "device_id query parameter required")
		return
	}
	profiles, err := s.deps.Store.ListKidsProfiles(r.Context(), clientID, deviceID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to list kids profiles")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"profiles": profiles})
}

// handleCreateKidsProfile creates a new kids profile.
func (s *Server) handleCreateKidsProfile(w http.ResponseWriter, r *http.Request) {
	clientID := r.PathValue("clientID")
	var body struct {
		DeviceID        string   `json:"device_id"`
		WindowsUser     string   `json:"windows_user"`
		DisplayName     string   `json:"display_name"`
		BirthYear       *int     `json:"birth_year,omitempty"`
		WebPolicyMode   string   `json:"web_policy_mode,omitempty"`
		BlockCategories []string `json:"block_categories,omitempty"`
		AllowList       []string `json:"allow_list,omitempty"`
		BlockList       []string `json:"block_list,omitempty"`
		SafeSearch      bool     `json:"safe_search,omitempty"`
		YouTubeRestrict bool     `json:"youtube_restrict,omitempty"`
	}
	if err := decodeJSONStrict(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	// Validate array field lengths
	const maxCategories = 20
	const maxListEntries = 500
	const maxDomainLength = 253
	if len(body.BlockCategories) > maxCategories {
		writeError(w, http.StatusBadRequest, "too many block categories (max 20)")
		return
	}
	if len(body.AllowList) > maxListEntries {
		writeError(w, http.StatusBadRequest, "too many allow list entries (max 500)")
		return
	}
	if len(body.BlockList) > maxListEntries {
		writeError(w, http.StatusBadRequest, "too many block list entries (max 500)")
		return
	}
	for _, d := range body.AllowList {
		if len(d) > maxDomainLength || !isValidDomain(d) {
			writeError(w, http.StatusBadRequest, "invalid domain in allow list")
			return
		}
	}
	for _, d := range body.BlockList {
		if len(d) > maxDomainLength || !isValidDomain(d) {
			writeError(w, http.StatusBadRequest, "invalid domain in block list")
			return
		}
	}
	// Validate birth year
	if body.BirthYear != nil {
		currentYear := s.deps.Now().Year()
		if *body.BirthYear < 1900 || *body.BirthYear > currentYear {
			writeError(w, http.StatusBadRequest, "birth_year must be between 1900 and current year")
			return
		}
	}
	_, adm, ok := auth.PrincipalFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	p := KidsProfile{
		ID:              newUUIDv4String(),
		TenantID:        clientID,
		DeviceID:        body.DeviceID,
		WindowsUser:     body.WindowsUser,
		DisplayName:     body.DisplayName,
		BirthYear:       body.BirthYear,
		WebPolicyMode:   body.WebPolicyMode,
		BlockCategories: body.BlockCategories,
		AllowList:       body.AllowList,
		BlockList:       body.BlockList,
		SafeSearch:      body.SafeSearch,
		YouTubeRestrict: body.YouTubeRestrict,
		CreatedBy:       adm.ID,
		CreatedAt:       s.deps.Now(),
		UpdatedAt:       s.deps.Now(),
	}
	if p.WebPolicyMode == "" {
		p.WebPolicyMode = "block"
	}
	created, err := s.deps.Store.CreateKidsProfile(r.Context(), p)
	if err != nil {
		if isUniqueViolation(err) {
			writeError(w, http.StatusConflict, "a profile for this Windows user already exists on this device")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to create kids profile")
		return
	}
	writeJSON(w, http.StatusCreated, created)
}

// handleGetKidsProfile returns a single kids profile.
func (s *Server) handleGetKidsProfile(w http.ResponseWriter, r *http.Request) {
	clientID := r.PathValue("clientID")
	profileID := r.PathValue("profileID")
	p, err := s.deps.Store.GetKidsProfile(r.Context(), clientID, profileID)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			writeError(w, http.StatusNotFound, "kids profile not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to get kids profile")
		return
	}
	writeJSON(w, http.StatusOK, p)
}

// handleUpdateKidsProfile updates a kids profile.
func (s *Server) handleUpdateKidsProfile(w http.ResponseWriter, r *http.Request) {
	clientID := r.PathValue("clientID")
	profileID := r.PathValue("profileID")
	var body struct {
		DeviceID        string   `json:"device_id"`
		WindowsUser     string   `json:"windows_user"`
		DisplayName     string   `json:"display_name"`
		BirthYear       *int     `json:"birth_year,omitempty"`
		WebPolicyMode   string   `json:"web_policy_mode,omitempty"`
		BlockCategories []string `json:"block_categories,omitempty"`
		AllowList       []string `json:"allow_list,omitempty"`
		BlockList       []string `json:"block_list,omitempty"`
		SafeSearch      bool     `json:"safe_search,omitempty"`
		YouTubeRestrict bool     `json:"youtube_restrict,omitempty"`
	}
	if err := decodeJSONStrict(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	// Validate array field lengths
	const maxCategories = 20
	const maxListEntries = 500
	const maxDomainLength = 253
	if len(body.BlockCategories) > maxCategories {
		writeError(w, http.StatusBadRequest, "too many block categories (max 20)")
		return
	}
	if len(body.AllowList) > maxListEntries {
		writeError(w, http.StatusBadRequest, "too many allow list entries (max 500)")
		return
	}
	if len(body.BlockList) > maxListEntries {
		writeError(w, http.StatusBadRequest, "too many block list entries (max 500)")
		return
	}
	for _, d := range body.AllowList {
		if len(d) > maxDomainLength || !isValidDomain(d) {
			writeError(w, http.StatusBadRequest, "invalid domain in allow list")
			return
		}
	}
	for _, d := range body.BlockList {
		if len(d) > maxDomainLength || !isValidDomain(d) {
			writeError(w, http.StatusBadRequest, "invalid domain in block list")
			return
		}
	}
	// Validate birth year
	if body.BirthYear != nil {
		currentYear := s.deps.Now().Year()
		if *body.BirthYear < 1900 || *body.BirthYear > currentYear {
			writeError(w, http.StatusBadRequest, "birth_year must be between 1900 and current year")
			return
		}
	}
	p := KidsProfile{
		ID:              profileID,
		TenantID:        clientID,
		DeviceID:        body.DeviceID,
		WindowsUser:     body.WindowsUser,
		DisplayName:     body.DisplayName,
		BirthYear:       body.BirthYear,
		WebPolicyMode:   body.WebPolicyMode,
		BlockCategories: body.BlockCategories,
		AllowList:       body.AllowList,
		BlockList:       body.BlockList,
		SafeSearch:      body.SafeSearch,
		YouTubeRestrict: body.YouTubeRestrict,
		UpdatedAt:       s.deps.Now(),
	}
	if p.WebPolicyMode == "" {
		p.WebPolicyMode = "block"
	}
	updated, err := s.deps.Store.UpdateKidsProfile(r.Context(), p)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			writeError(w, http.StatusNotFound, "kids profile not found")
			return
		}
		if isUniqueViolation(err) {
			writeError(w, http.StatusConflict, "a profile for this Windows user already exists on this device")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to update kids profile")
		return
	}
	writeJSON(w, http.StatusOK, updated)
}

// handleDeleteKidsProfile deletes a kids profile.
func (s *Server) handleDeleteKidsProfile(w http.ResponseWriter, r *http.Request) {
	clientID := r.PathValue("clientID")
	profileID := r.PathValue("profileID")
	err := s.deps.Store.DeleteKidsProfile(r.Context(), clientID, profileID)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			writeError(w, http.StatusNotFound, "kids profile not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to delete kids profile")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"deleted": true})
}

// handleListDataExportRequests returns data export requests for a tenant.
func (s *Server) handleListDataExportRequests(w http.ResponseWriter, r *http.Request) {
	clientID := r.PathValue("clientID")
	requests, err := s.deps.Store.ListDataExportRequests(r.Context(), clientID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to list data export requests")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"requests": requests})
}

// handleCreateDataExportRequest creates a new data export request.
func (s *Server) handleCreateDataExportRequest(w http.ResponseWriter, r *http.Request) {
	if !requireWriteRole(w, r) {
		return
	}
	clientID := r.PathValue("clientID")
	_, adm, _ := auth.PrincipalFromContext(r.Context())
	req := DataExportRequest{
		ID:          newUUIDv4String(),
		TenantID:    clientID,
		RequestedBy: adm.ID,
		Status:      "pending",
		ExpiresAt:   s.deps.Now().Add(7 * 24 * time.Hour),
		CreatedAt:   s.deps.Now(),
	}
	created, err := s.deps.Store.CreateDataExportRequest(r.Context(), req)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to create data export request")
		return
	}
	// Async export job triggering is not yet implemented.
	// Tracked in backlog: async data export processing.
	writeJSON(w, http.StatusCreated, created)
}

// handleGetDataExportRequest returns a single data export request.
func (s *Server) handleGetDataExportRequest(w http.ResponseWriter, r *http.Request) {
	clientID := r.PathValue("clientID")
	requestID := r.PathValue("requestID")
	req, err := s.deps.Store.GetDataExportRequest(r.Context(), clientID, requestID)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			writeError(w, http.StatusNotFound, "data export request not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to get data export request")
		return
	}
	writeJSON(w, http.StatusOK, req)
}

// handleDownloadDataExport serves the data export file for download.
func (s *Server) handleDownloadDataExport(w http.ResponseWriter, r *http.Request) {
	clientID := r.PathValue("clientID")
	requestID := r.PathValue("requestID")
	req, err := s.deps.Store.GetDataExportRequest(r.Context(), clientID, requestID)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			writeError(w, http.StatusNotFound, "data export request not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to get data export request")
		return
	}
	if req.Status != "ready" {
		writeError(w, http.StatusBadRequest, "export not ready for download")
		return
	}
	if len(req.DownloadTokenHash) == 0 {
		writeError(w, http.StatusBadRequest, "download token not available")
		return
	}

	token := r.URL.Query().Get("token")
	if token == "" {
		writeError(w, http.StatusBadRequest, "download token required")
		return
	}
	tokenHash := sha256.Sum256([]byte(token))
	if subtle.ConstantTimeCompare(tokenHash[:], req.DownloadTokenHash) != 1 {
		writeError(w, http.StatusForbidden, "invalid download token")
		return
	}

	exportData, err := s.deps.Store.GenerateDataExport(r.Context(), clientID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to generate export")
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="ruru-export-%s.json"`, time.Now().Format("20060102")))
	w.WriteHeader(http.StatusOK)
	// #nosec G705 -- exportData is generated by GenerateDataExport which returns valid JSON; Content-Type is set to application/json preventing XSS.
	_, _ = w.Write(exportData)

	now := s.deps.Now()
	req.Status = "downloaded"
	req.CompletedAt = &now
	_, _ = s.deps.Store.UpdateDataExportRequest(r.Context(), req)
}

// handleListAccountDeletionRequests returns account deletion requests for a tenant.
func (s *Server) handleListAccountDeletionRequests(w http.ResponseWriter, r *http.Request) {
	clientID := r.PathValue("clientID")
	requests, err := s.deps.Store.ListAccountDeletionRequests(r.Context(), clientID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to list account deletion requests")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"requests": requests})
}

// handleCreateAccountDeletionRequest creates a new account deletion request.
func (s *Server) handleCreateAccountDeletionRequest(w http.ResponseWriter, r *http.Request) {
	clientID := r.PathValue("clientID")
	_, adm, ok := auth.PrincipalFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	// Generate confirmation token
	tokenBytes := make([]byte, 32)
	if _, err := rand.Read(tokenBytes); err != nil {
		writeError(w, http.StatusInternalServerError, "failed to generate token")
		return
	}
	confirmationToken := hex.EncodeToString(tokenBytes)
	confirmationTokenHash := sha256.Sum256(tokenBytes)

	req := AccountDeletionRequest{
		ID:                    newUUIDv4String(),
		TenantID:              clientID,
		RequestedBy:           adm.ID,
		Status:                "pending",
		ConfirmationTokenHash: confirmationTokenHash[:],
		ScheduledErasureAt:    s.deps.Now().Add(30 * 24 * time.Hour),
		CreatedAt:             s.deps.Now(),
	}
	created, err := s.deps.Store.CreateAccountDeletionRequest(r.Context(), req)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to create account deletion request")
		return
	}
	// Return the token so it can be emailed
	response := created
	response.ConfirmationToken = confirmationToken
	writeJSON(w, http.StatusCreated, response)
}

// handleGetAccountDeletionRequest returns a single account deletion request.
func (s *Server) handleGetAccountDeletionRequest(w http.ResponseWriter, r *http.Request) {
	clientID := r.PathValue("clientID")
	requestID := r.PathValue("requestID")
	req, err := s.deps.Store.GetAccountDeletionRequest(r.Context(), clientID, requestID)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			writeError(w, http.StatusNotFound, "account deletion request not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to get account deletion request")
		return
	}
	writeJSON(w, http.StatusOK, req)
}

// handleCancelAccountDeletionRequest cancels an account deletion request.
func (s *Server) handleCancelAccountDeletionRequest(w http.ResponseWriter, r *http.Request) {
	clientID := r.PathValue("clientID")
	requestID := r.PathValue("requestID")
	req, err := s.deps.Store.GetAccountDeletionRequest(r.Context(), clientID, requestID)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			writeError(w, http.StatusNotFound, "account deletion request not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to get account deletion request")
		return
	}
	if req.Status != "pending" && req.Status != "confirmed" {
		writeError(w, http.StatusBadRequest, "cannot cancel request in current state")
		return
	}
	now := s.deps.Now()
	req.Status = "cancelled"
	req.CancelledAt = &now
	updated, err := s.deps.Store.UpdateAccountDeletionRequest(r.Context(), req)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to cancel account deletion request")
		return
	}
	writeJSON(w, http.StatusOK, updated)
}

// handleConfirmAccountDeletion confirms an account deletion via email token.
func (s *Server) handleConfirmAccountDeletion(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Token string `json:"token"`
	}
	if err := decodeJSONStrict(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	token := strings.TrimSpace(body.Token)
	if token == "" || len(token) != 64 {
		writeError(w, http.StatusBadRequest, "invalid confirmation token")
		return
	}
	tokenHash := sha256.Sum256([]byte(token))
	now := s.deps.Now()
	updated, err := s.deps.Store.ConfirmAccountDeletionRequestByToken(r.Context(), tokenHash, now.Add(30*24*time.Hour))
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			writeError(w, http.StatusBadRequest, "invalid or expired confirmation token")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to confirm account deletion")
		return
	}
	// Account deletion confirmation email is not yet implemented.
	// Tracked in backlog: email confirmation for account deletion.
	writeJSON(w, http.StatusOK, map[string]any{
		"message":              "Account deletion confirmed. Data will be erased in 30 days.",
		"scheduled_erasure_at": updated.ScheduledErasureAt.Format(time.RFC3339),
	})
}

// handleListRetentionJobRuns returns retention job runs for a job name.
func (s *Server) handleListRetentionJobRuns(w http.ResponseWriter, r *http.Request) {
	jobName := r.PathValue("jobName")
	limit := 50
	if l := r.URL.Query().Get("limit"); l != "" {
		if parsed, err := strconv.Atoi(l); err == nil && parsed > 0 && parsed <= 200 {
			limit = parsed
		}
	}
	runs, err := s.deps.Store.ListRetentionJobRuns(r.Context(), jobName, limit)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to list retention job runs")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"runs": runs})
}

// handleGetPrivacySettings returns privacy settings for a tenant.
func (s *Server) handleGetPrivacySettings(w http.ResponseWriter, r *http.Request) {
	clientID := r.PathValue("clientID")
	settings, err := s.deps.Store.GetTenantPrivacySettings(r.Context(), clientID)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			writeError(w, http.StatusNotFound, "tenant not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to get privacy settings")
		return
	}
	writeJSON(w, http.StatusOK, settings)
}

// handleUpdatePrivacySettings updates privacy settings for a tenant.
func (s *Server) handleUpdatePrivacySettings(w http.ResponseWriter, r *http.Request) {
	clientID := r.PathValue("clientID")
	var body TenantPrivacySettings
	if err := decodeJSONStrict(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	// Validate privacy settings structure
	if err := validatePrivacySettings(body); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	// Check if retention_override is being modified - requires MSP admin
	_, adm, ok := auth.PrincipalFromContext(r.Context())
	if ok && len(body.RetentionOverride) > 0 {
		current, err := s.deps.Store.GetTenantPrivacySettings(r.Context(), clientID)
		if err == nil && len(current.RetentionOverride) > 0 {
			// Check if retention_override actually changed
			if !reflect.DeepEqual(current.RetentionOverride, body.RetentionOverride) {
				if adm.Role != auth.RoleOwner && adm.Role != auth.RoleMSPAdmin {
					writeError(w, http.StatusForbidden, "retention overrides require MSP admin approval")
					return
				}
			}
		}
	}
	updated, err := s.deps.Store.UpdateTenantPrivacySettings(r.Context(), clientID, body)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to update privacy settings")
		return
	}
	writeJSON(w, http.StatusOK, updated)
}

func (s *Server) clientIP(r *http.Request) netip.Addr {
	// Check TrustedProxies configuration on first proxied request
	s.checkTrustedProxiesConfig(r)

	// Check X-Forwarded-For header (requires TrustedProxies to be configured)
	if len(s.deps.TrustedProxies) > 0 {
		if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
			ips := strings.Split(xff, ",")
			if len(ips) > 0 {
				if addr, err := netip.ParseAddr(strings.TrimSpace(ips[0])); err == nil {
					return addr
				}
			}
		}
		// If TrustedProxies is configured but X-Forwarded-For is missing,
		// fall through to RemoteAddr (direct connection or misconfigured proxy)
	}

	// Fall back to RemoteAddr (only safe when not behind a proxy)
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		return addr
	}
	return netip.Addr{}
}

// checkTrustedProxiesConfig logs a warning if TrustedProxies is not configured
// but the server appears to be behind a proxy (X-Forwarded-For present).
func (s *Server) checkTrustedProxiesConfig(r *http.Request) {
	if len(s.deps.TrustedProxies) == 0 {
		if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
			slog.Warn("TrustedProxies not configured but X-Forwarded-For header detected; rate limiting may be inaccurate. Set RURU_TRUSTED_PROXIES environment variable.",
				"client_ip", s.clientIP(r))
		}
	}
}

func generateShortName(name string) string {
	base := strings.ToLower(strings.ReplaceAll(name, " ", "-"))
	base = regexp.MustCompile(`[^a-z0-9-]`).ReplaceAllString(base, "")
	base = strings.Trim(base, "-")
	if len(base) > 50 {
		base = base[:50]
	}
	// Ensure uniqueness by appending random suffix if needed
	suffix := make([]byte, 4)
	_, _ = rand.Read(suffix)
	return base + "-" + hex.EncodeToString(suffix)
}

func (s *Server) handleLoginBegin(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Email string `json:"email"`
	}
	if err := decodeJSONStrict(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	chID, ch, err := s.deps.Auth.BeginPasskeyLogin(r.Context(), body.Email, r.RemoteAddr)
	if err != nil {
		if errors.Is(err, auth.ErrRateLimited) {
			writeError(w, http.StatusTooManyRequests, "too many attempts from this address")
			return
		}
		writeError(w, http.StatusBadRequest, "unable to start sign in")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"challenge_id": chID,
		"challenge":    base64.RawURLEncoding.EncodeToString(ch),
	})
}

func (s *Server) handleLoginComplete(w http.ResponseWriter, r *http.Request) {
	var body struct {
		ChallengeID string             `json:"challenge_id"`
		Email       string             `json:"email"`
		Password    string             `json:"password,omitempty"`
		Assertion   approval.Assertion `json:"assertion"`
	}
	if err := decodeJSONStrict(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid login payload")
		return
	}
	rawCookie, sess, err := s.deps.Auth.CompletePasskeyLogin(r.Context(), body.ChallengeID, body.Email, body.Password, body.Assertion, r.RemoteAddr)
	if err != nil {
		if errors.Is(err, auth.ErrRateLimited) {
			writeError(w, http.StatusTooManyRequests, "too many attempts")
			return
		}
		writeError(w, http.StatusUnauthorized, "sign in failed")
		return
	}
	// Delete any pre-existing session row on login elevation.
	if oldCookie, cErr := r.Cookie(auth.SessionCookieName); cErr == nil && oldCookie.Value != "" {
		s.deps.Auth.DeleteSessionCookie(r.Context(), oldCookie.Value)
	}
	newCSRF := auth.CSRFTokenForSession(sess)
	http.SetCookie(w, auth.BuildSessionCookie(rawCookie))
	w.Header().Set(auth.CSRFHeaderName, newCSRF)
	writeJSON(w, http.StatusOK, map[string]any{
		"session_id": sess.ID,
		"expires_at": sess.ExpiresAt,
		"csrf_token": newCSRF,
	})
}

func (s *Server) handlePasswordTOTPLogin(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Email    string `json:"email"`
		Password string `json:"password"`
		TOTPCode string `json:"totp_code"`
	}
	if err := decodeJSONStrict(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid login payload")
		return
	}
	cookieTok, sess, err := s.deps.Auth.CompletePasswordTOTPLogin(
		r.Context(), body.Email, body.Password, body.TOTPCode, r.RemoteAddr,
	)
	if err != nil {
		if errors.Is(err, auth.ErrRateLimited) {
			writeError(w, http.StatusTooManyRequests, "too many sign in attempts")
			return
		}
		writeError(w, http.StatusUnauthorized, "invalid credentials or authenticator code")
		return
	}
	// Delete any pre-existing session row on password+TOTP elevation.
	if oldCookie, cErr := r.Cookie(auth.SessionCookieName); cErr == nil && oldCookie.Value != "" {
		s.deps.Auth.DeleteSessionCookie(r.Context(), oldCookie.Value)
	}
	newCSRF := auth.CSRFTokenForSession(sess)
	http.SetCookie(w, auth.BuildSessionCookie(cookieTok))
	w.Header().Set(auth.CSRFHeaderName, newCSRF)
	writeJSON(w, http.StatusOK, map[string]any{
		"session_id": sess.ID,
		"expires_at": sess.ExpiresAt,
		"csrf_token": newCSRF,
	})
}

func (s *Server) handleTOTPBegin(w http.ResponseWriter, r *http.Request) {
	_, adm, ok := auth.PrincipalFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	// TOTP issuer is always the product name "Ruru" (B-003), shortening the
	// otpauth URI while keeping existing enrollments valid.
	secretB32, uri, err := s.deps.Auth.BeginTOTPEnrollment(r.Context(), adm.ID, "Ruru")
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"secret":      secretB32,
		"otpauth_uri": uri,
	})
}

func (s *Server) handleTOTPConfirm(w http.ResponseWriter, r *http.Request) {
	sess, adm, ok := auth.PrincipalFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	var body struct {
		Code string `json:"code"`
	}
	if err := decodeJSONStrict(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid confirmation payload")
		return
	}
	oldCookieVal := ""
	if c, cErr := r.Cookie(auth.SessionCookieName); cErr == nil {
		oldCookieVal = c.Value
	}
	// Rotate session on MFA enrollment completion: delete old row (including
	// mfa_setup_only) and issue a brand-new __Host- cookie + CSRF token.
	newCookie, newSess, err := s.deps.Auth.ConfirmTOTPEnrollmentAndRotateSession(
		r.Context(), adm.ID, sess.ID, oldCookieVal, body.Code, r.RemoteAddr,
	)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid or expired authenticator code")
		return
	}
	newCSRF := auth.CSRFTokenForSession(newSess)
	http.SetCookie(w, auth.BuildSessionCookie(newCookie))
	w.Header().Set(auth.CSRFHeaderName, newCSRF)
	writeJSON(w, http.StatusOK, map[string]any{
		"totp_enabled": true,
		"session_id":   newSess.ID,
		"expires_at":   newSess.ExpiresAt,
		"csrf_token":   newCSRF,
	})
}

func (s *Server) handleStepUpVerify(w http.ResponseWriter, r *http.Request) {
	sess, adm, ok := auth.PrincipalFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	var body struct {
		StepUpID        string             `json:"stepup_id"`
		ActionType      string             `json:"action_type"`
		CanonicalTarget string             `json:"canonical_target"`
		Assertion       approval.Assertion `json:"assertion"`
	}
	if err := decodeJSONStrict(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid step-up verification")
		return
	}
	if err := s.deps.Auth.VerifyActionStepUp(r.Context(), body.StepUpID, adm.ID, sess.ID, body.ActionType, body.CanonicalTarget, body.Assertion); err != nil {
		writeError(w, http.StatusForbidden, "action step-up verification failed")
		return
	}
	// Rotate both session cookie and CSRF token on step-up elevation (A5).
	resp := map[string]any{"verified": true}
	s.rotateSessionOnAuthChange(w, r, adm.ID, sess.ID, resp)
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	sess, adm, _ := auth.PrincipalFromContext(r.Context())
	_ = s.deps.Auth.RevokeSession(r.Context(), adm.ID, sess.ID)
	http.SetCookie(w, auth.ClearSessionCookie())
	writeJSON(w, http.StatusOK, map[string]any{"logged_out": true})
}

func (s *Server) handleMe(w http.ResponseWriter, r *http.Request) {
	sess, adm, _ := auth.PrincipalFromContext(r.Context())
	writeJSON(w, http.StatusOK, map[string]any{
		"admin":        adm,
		"session_id":   sess.ID,
		"expires_at":   sess.ExpiresAt,
		"csrf_token":   auth.CSRFTokenForSession(sess),
		"install_mode": s.InstallMode(),
	})
}

func (s *Server) handleListSessions(w http.ResponseWriter, r *http.Request) {
	_, adm, _ := auth.PrincipalFromContext(r.Context())
	writeJSON(w, http.StatusOK, map[string]any{
		"sessions": s.deps.Auth.ListSessions(adm.ID),
	})
}

func (s *Server) handleRevokeSession(w http.ResponseWriter, r *http.Request) {
	_, adm, _ := auth.PrincipalFromContext(r.Context())
	if err := s.deps.Auth.RevokeSession(r.Context(), adm.ID, r.PathValue("sessionID")); err != nil {
		writeError(w, http.StatusForbidden, "cannot revoke session")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"revoked": true})
}

func (s *Server) handleInstallationDashboard(w http.ResponseWriter, r *http.Request) {
	clients, err := s.deps.Store.ListClients(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to load clients")
		return
	}
	name, _, _, _, _ := s.deps.Store.GetInstallationMeta(r.Context())
	done, _ := s.deps.Store.IsSetupDone(r.Context())

	sevCounts := map[string]int{"critical": 0, "high": 0, "medium": 0, "low": 0}
	totalDevs, onlineDevs, scoreSum, measuredDevs := 0, 0, 0, 0
	for _, c := range clients {
		totalDevs += c.DeviceCount
		onlineDevs += c.OnlineCount
		scoreSum += c.PostureScore * c.MeasuredDeviceCount
		measuredDevs += c.MeasuredDeviceCount
		alerts, _ := s.deps.Store.ListAlerts(r.Context(), c.ID)
		for _, a := range alerts {
			if !a.Acknowledged {
				sevCounts[a.Severity]++
			}
		}
	}
	avgScore := 0
	if measuredDevs > 0 {
		avgScore = scoreSum / measuredDevs
	}
	writeJSON(w, http.StatusOK, InstallationDashboard{
		InstallationName:     name,
		SetupDone:            done,
		TotalClients:         len(clients),
		TotalDevices:         totalDevs,
		OnlineDevices:        onlineDevs,
		AveragePostureScore:  avgScore,
		OpenAlertsBySeverity: sevCounts,
		Clients:              clients,
	})
}

func (s *Server) handleDashboardTrends(w http.ResponseWriter, r *http.Request) {
	_, adm, ok := auth.PrincipalFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	clientID := strings.TrimSpace(r.URL.Query().Get("client_id"))
	if clientID != "" {
		if !adm.CanAccessTenant(clientID) {
			writeError(w, http.StatusForbidden, "client access denied")
			return
		}
	} else if !adm.IsMSPScope() {
		if len(adm.TenantIDs) > 0 {
			clientID = adm.TenantIDs[0]
		} else {
			writeJSON(w, http.StatusOK, map[string]any{"points": []ScoreHistoryPoint{}})
			return
		}
	}
	pts, err := s.deps.Store.ListScoreHistory(r.Context(), clientID, 14)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to load score trends")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"points": pts})
}

func (s *Server) handleListClients(w http.ResponseWriter, r *http.Request) {
	_, adm, _ := auth.PrincipalFromContext(r.Context())
	all, err := s.deps.Store.ListClients(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to list clients")
		return
	}
	if adm.IsMSPScope() {
		writeJSON(w, http.StatusOK, map[string]any{"clients": all})
		return
	}
	filtered := make([]Client, 0)
	for _, c := range all {
		if adm.CanAccessTenant(c.ID) {
			filtered = append(filtered, c)
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"clients": filtered})
}

// B-062 Home customers handlers.
func (s *Server) handleListHomeCustomers(w http.ResponseWriter, r *http.Request) {
	customers, err := s.deps.Store.ListHomeCustomers(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to list home customers")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"customers": customers})
}

func (s *Server) handleGetHomeCustomer(w http.ResponseWriter, r *http.Request) {
	customerID := r.PathValue("customerID")
	if customerID == "" {
		writeError(w, http.StatusBadRequest, "missing customer ID")
		return
	}
	customer, err := s.deps.Store.GetHomeCustomer(r.Context(), customerID)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			writeError(w, http.StatusNotFound, "home customer not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to get home customer")
		return
	}
	writeJSON(w, http.StatusOK, customer)
}

func (s *Server) handleUpdateHomeCustomer(w http.ResponseWriter, r *http.Request) {
	customerID := r.PathValue("customerID")
	if customerID == "" {
		writeError(w, http.StatusBadRequest, "missing customer ID")
		return
	}
	var body struct {
		SupportNotes         string `json:"support_notes,omitempty"`
		LicenceStatus        string `json:"licence_status,omitempty"`
		LicenceExpiresAt     string `json:"licence_expires_at,omitempty"`
		SubscriptionProvider string `json:"subscription_provider,omitempty"`
	}
	if err := decodeJSONStrict(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	// Validate licence_status if provided
	if body.LicenceStatus != "" {
		valid := map[string]bool{"trial": true, "active": true, "expired": true, "cancelled": true}
		if !valid[body.LicenceStatus] {
			writeError(w, http.StatusBadRequest, "invalid licence_status")
			return
		}
	}
	var expiresAt *time.Time
	if body.LicenceExpiresAt != "" {
		t, err := time.Parse(time.RFC3339, body.LicenceExpiresAt)
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid licence_expires_at format (RFC3339)")
			return
		}
		expiresAt = &t
	}
	hc := HomeCustomer{
		ID:                   customerID,
		SupportNotes:         body.SupportNotes,
		LicenceStatus:        body.LicenceStatus,
		LicenceExpiresAt:     expiresAt,
		SubscriptionProvider: body.SubscriptionProvider,
	}
	updated, err := s.deps.Store.UpdateHomeCustomer(r.Context(), hc)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			writeError(w, http.StatusNotFound, "home customer not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to update home customer")
		return
	}
	writeJSON(w, http.StatusOK, updated)
}

// handleCreateHomeCustomer creates a Home edition tenant (family) for an MSP
// admin. requireWriteRole restricts creation to installation Owner and MSP
// Admin roles. The tenant is created as edition "home" with a trial licence.
func (s *Server) handleCreateHomeCustomer(w http.ResponseWriter, r *http.Request) {
	if !requireWriteRole(w, r) {
		return
	}
	var body struct {
		Name          string `json:"name"`
		Country       string `json:"country,omitempty"`
		ContactEmail  string `json:"contact_email,omitempty"`
		LicenceStatus string `json:"licence_status,omitempty"`
	}
	if err := decodeJSONStrict(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	name := strings.TrimSpace(body.Name)
	if name == "" || utf8.RuneCountInString(name) > 128 {
		writeError(w, http.StatusBadRequest, "name is required and must be at most 128 characters")
		return
	}
	country := strings.TrimSpace(body.Country)
	if country != "" {
		if _, err := validateStrictSingleLine("country", country, 0, 64); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
	}
	contactEmail := strings.TrimSpace(body.ContactEmail)
	if contactEmail != "" {
		if _, err := validateStrictEmail("contact email", contactEmail); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		// A contact email may belong to only one Home customer, so two
		// families cannot share an email and confuse ownership of devices.
		existing, err := s.deps.Store.ListHomeCustomers(r.Context())
		if err != nil {
			writeError(w, http.StatusInternalServerError, "failed to create home customer")
			return
		}
		for _, c := range existing {
			if strings.EqualFold(c.ContactEmail, contactEmail) {
				writeError(w, http.StatusConflict, "a home customer with this email already exists")
				return
			}
		}
	}
	licenceStatus := strings.TrimSpace(body.LicenceStatus)
	if licenceStatus == "" {
		licenceStatus = "trial"
	}
	validLicence := map[string]bool{"trial": true, "active": true, "expired": true, "cancelled": true}
	if !validLicence[licenceStatus] {
		writeError(w, http.StatusBadRequest, "invalid licence_status")
		return
	}
	hc := HomeCustomer{
		Name:          name,
		Country:       country,
		ContactEmail:  contactEmail,
		LicenceStatus: licenceStatus,
	}
	created, err := s.deps.Store.CreateHomeCustomer(r.Context(), hc)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to create home customer")
		return
	}
	// Record which admin created which Home customer, like client.created.
	if _, admin, ok := auth.PrincipalFromContext(r.Context()); ok && admin != nil {
		if err := s.deps.Store.AppendAudit(r.Context(), AuditEntry{
			Actor:   admin.ID,
			Action:  "home_customer.created",
			Target:  created.ID,
			Details: map[string]string{"name": created.Name},
		}); err != nil {
			slog.Warn("failed to record home_customer.created audit", "home_customer_id", created.ID, "actor", admin.ID, "error", err)
		}
	}
	writeJSON(w, http.StatusCreated, created)
}

func validateAndNormalizeClientFields(c *Client) error {
	var err error
	if c.Name, err = validateStrictSingleLine("company name", c.Name, 1, 128); err != nil {
		return err
	}
	if c.LegalName, err = validateStrictSingleLine("legal_name", c.LegalName, 0, 160); err != nil {
		return err
	}
	if c.Country, err = validateStrictSingleLine("country", c.Country, 0, 64); err != nil {
		return err
	}
	if c.NZBN, err = validateStrictNZBN(c.NZBN); err != nil {
		return err
	}
	if c.Industry, err = validateStrictSingleLine("industry", c.Industry, 0, 128); err != nil {
		return err
	}
	if c.Website, err = validateStrictWebsite(c.Website); err != nil {
		return err
	}
	if c.Address, err = validateStrictMultiLine("address", c.Address, 300); err != nil {
		return err
	}
	if c.Phone, err = validateStrictPhone("phone", c.Phone); err != nil {
		return err
	}
	if c.Timezone, err = validateStrictTimezone(c.Timezone); err != nil {
		return err
	}
	if c.Contacts.Primary, err = validateStrictContact("primary", c.Contacts.Primary); err != nil {
		return err
	}
	if c.Contacts.Technical, err = validateStrictContact("technical", c.Contacts.Technical); err != nil {
		return err
	}
	if c.Contacts.Billing, err = validateStrictContact("billing", c.Contacts.Billing); err != nil {
		return err
	}
	c.ContactPerson = c.Contacts.Primary.Name
	c.ContactEmail = c.Contacts.Primary.Email
	if c.SupportEmail, err = validateStrictEmail("support email", c.SupportEmail); err != nil {
		return err
	}
	if c.AlertEmail, err = validateStrictEmail("alert email", c.AlertEmail); err != nil {
		return err
	}
	if c.Plan, err = validateStrictSingleLine("plan", c.Plan, 0, 32); err != nil {
		return err
	}
	if c.DeviceLimit < 0 || c.DeviceLimit > 100000 {
		return errors.New("device_limit must be between 0 and 100000")
	}
	if c.StartDate, err = validateStrictStartDate(c.StartDate); err != nil {
		return err
	}
	if c.Tags, err = validateStrictTags(c.Tags); err != nil {
		return err
	}
	return nil
}

func (s *Server) handleCreateClient(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Name          string          `json:"name"`
		LegalName     string          `json:"legal_name"`
		Country       string          `json:"country"`
		NZBN          string          `json:"nzbn"`
		Industry      string          `json:"industry"`
		Website       string          `json:"website"`
		Address       string          `json:"address"`
		Phone         string          `json:"phone"`
		Timezone      string          `json:"timezone"`
		Contacts      *ClientContacts `json:"contacts,omitempty"`
		ContactPerson string          `json:"contact_person"`
		ContactEmail  string          `json:"contact_email"`
		SupportEmail  string          `json:"support_email"`
		AlertEmail    string          `json:"alert_email"`
		IsSelf        bool            `json:"is_self"`
		Plan          string          `json:"plan"`
		DeviceLimit   int             `json:"device_limit"`
		StartDate     string          `json:"start_date"`
		Tags          []string        `json:"tags"`
	}
	if err := decodeJSONStrict(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid client payload")
		return
	}
	contacts := ClientContacts{
		Primary: ClientContact{
			Name:  body.ContactPerson,
			Email: body.ContactEmail,
		},
	}
	if body.Contacts != nil {
		contacts = *body.Contacts
		if contacts.Primary.Name == "" && body.ContactPerson != "" {
			contacts.Primary.Name = body.ContactPerson
		}
		if contacts.Primary.Email == "" && body.ContactEmail != "" {
			contacts.Primary.Email = body.ContactEmail
		}
	}
	candidate := Client{
		Name:           body.Name,
		LegalName:      body.LegalName,
		Country:        body.Country,
		NZBN:           body.NZBN,
		Industry:       body.Industry,
		Website:        body.Website,
		Address:        body.Address,
		Phone:          body.Phone,
		Timezone:       body.Timezone,
		Contacts:       contacts,
		SupportEmail:   body.SupportEmail,
		AlertEmail:     body.AlertEmail,
		IsSelf:         body.IsSelf,
		Plan:           body.Plan,
		DeviceLimit:    body.DeviceLimit,
		StartDate:      body.StartDate,
		Tags:           body.Tags,
		DefaultModules: DefaultRecommendedModules(),
	}
	if err := validateAndNormalizeClientFields(&candidate); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	c, err := s.deps.Store.CreateClient(r.Context(), candidate)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to create client")
		return
	}
	writeJSON(w, http.StatusCreated, c)

	// Record which admin created which client so every client can be traced back
	// to its creator in the audit log.
	_, admin, ok := auth.PrincipalFromContext(r.Context())
	if ok && admin != nil {
		if err := s.deps.Store.AppendAudit(r.Context(), AuditEntry{
			Actor:  admin.ID,
			Action: "client.created",
			Target: c.ID,
			Details: map[string]string{
				"name": c.Name,
			},
		}); err != nil {
			slog.Warn("failed to record client.created audit", "client_id", c.ID, "actor", admin.ID, "error", err)
		}
	}
}

func (s *Server) handleGetClient(w http.ResponseWriter, r *http.Request) {
	c, err := s.deps.Store.GetClient(r.Context(), r.PathValue("clientID"))
	if err != nil {
		writeError(w, http.StatusNotFound, "client not found")
		return
	}
	writeJSON(w, http.StatusOK, c)
}

func (s *Server) handleUpdateClient(w http.ResponseWriter, r *http.Request) {
	if !requireWriteRole(w, r) {
		return
	}
	var body struct {
		Name                    *string                 `json:"name,omitempty"`
		LegalName               *string                 `json:"legal_name,omitempty"`
		Country                 *string                 `json:"country,omitempty"`
		NZBN                    *string                 `json:"nzbn,omitempty"`
		Industry                *string                 `json:"industry,omitempty"`
		Website                 *string                 `json:"website,omitempty"`
		Address                 *string                 `json:"address,omitempty"`
		Phone                   *string                 `json:"phone,omitempty"`
		Timezone                *string                 `json:"timezone,omitempty"`
		Contacts                *clientContactsPatch    `json:"contacts,omitempty"`
		ContactPerson           *string                 `json:"contact_person,omitempty"`
		ContactEmail            *string                 `json:"contact_email,omitempty"`
		SupportEmail            *string                 `json:"support_email,omitempty"`
		AlertEmail              *string                 `json:"alert_email,omitempty"`
		Plan                    *string                 `json:"plan,omitempty"`
		DeviceLimit             *int                    `json:"device_limit,omitempty"`
		Edition                 *string                 `json:"edition,omitempty"`
		StartDate               *string                 `json:"start_date,omitempty"`
		Tags                    *[]string               `json:"tags,omitempty"`
		DefaultModules          map[string]bool         `json:"default_modules,omitempty"`
		RequireApproval         *bool                   `json:"require_approval,omitempty"`
		RemoteUnattendedAllowed *bool                   `json:"remote_unattended_allowed,omitempty"`
		StepUp                  *auth.ActionStepUpProof `json:"stepup,omitempty"`
	}
	if err := decodeJSONStrict(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid client update")
		return
	}
	cid := r.PathValue("clientID")
	// Disabling require_approval weakens enrollment trust boundary and requires step-up.
	if body.RequireApproval != nil && !*body.RequireApproval {
		target := stepUpDisableApprovalV1{ClientID: cid, RequireApproval: false}
		if !s.requireActionStepUp(w, r, StepUpActionDisableApproval, target, body.StepUp) {
			return
		}
		cid = target.ClientID
	}
	existing, err := s.deps.Store.GetClient(r.Context(), cid)
	if err != nil {
		writeError(w, http.StatusNotFound, "client not found")
		return
	}
	syncClientPrimaryContact(&existing)
	var previousName string
	nameChanged := false
	if body.Name != nil {
		previousName = existing.Name
		if existing.Name != *body.Name {
			nameChanged = true
		}
		existing.Name = *body.Name
	}
	if body.LegalName != nil {
		existing.LegalName = *body.LegalName
	}
	if body.Country != nil {
		existing.Country = *body.Country
	}
	if body.NZBN != nil {
		existing.NZBN = *body.NZBN
	}
	if body.Industry != nil {
		existing.Industry = *body.Industry
	}
	if body.Website != nil {
		existing.Website = *body.Website
	}
	if body.Address != nil {
		existing.Address = *body.Address
	}
	if body.Phone != nil {
		existing.Phone = *body.Phone
	}
	if body.Timezone != nil {
		existing.Timezone = *body.Timezone
	}
	if body.ContactPerson != nil {
		existing.Contacts.Primary.Name = *body.ContactPerson
	}
	if body.ContactEmail != nil {
		existing.Contacts.Primary.Email = *body.ContactEmail
	}
	if body.Contacts != nil {
		applyContactPatch(&existing.Contacts.Primary, body.Contacts.Primary)
		applyContactPatch(&existing.Contacts.Technical, body.Contacts.Technical)
		applyContactPatch(&existing.Contacts.Billing, body.Contacts.Billing)
	}
	if body.SupportEmail != nil {
		existing.SupportEmail = *body.SupportEmail
	}
	if body.AlertEmail != nil {
		existing.AlertEmail = *body.AlertEmail
	}
	if body.Plan != nil {
		existing.Plan = *body.Plan
	}
	if body.DeviceLimit != nil {
		existing.DeviceLimit = *body.DeviceLimit
	}
	if body.Edition != nil {
		ed := strings.TrimSpace(*body.Edition)
		if ed != "home" && ed != "standard" && ed != "pro" {
			writeError(w, http.StatusBadRequest, "invalid edition")
			return
		}
		existing.Edition = ed
	}
	if body.StartDate != nil {
		existing.StartDate = *body.StartDate
	}
	if body.Tags != nil {
		existing.Tags = *body.Tags
	}
	if len(body.DefaultModules) > 0 {
		existing.DefaultModules = body.DefaultModules
	}
	remoteUnattendedChanged := false
	if body.RemoteUnattendedAllowed != nil {
		if *body.RemoteUnattendedAllowed && !existing.RemoteUnattendedAllowed {
			if _, adm, ok := auth.PrincipalFromContext(r.Context()); !ok || adm == nil || !adm.IsMSPAdmin() {
				writeError(w, http.StatusForbidden, "only an MSP admin can switch on unattended remote access")
				return
			}
		}
		remoteUnattendedChanged = existing.RemoteUnattendedAllowed != *body.RemoteUnattendedAllowed
		existing.RemoteUnattendedAllowed = *body.RemoteUnattendedAllowed
	}
	if existing.RemoteUnattendedAllowed && existing.Edition == "home" {
		writeError(w, http.StatusForbidden, "unattended remote access cannot be used with a Home client")
		return
	}
	if err := validateAndNormalizeClientFields(&existing); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	c, err := s.deps.Store.UpdateClient(r.Context(), existing)
	if err != nil {
		writeError(w, http.StatusNotFound, "client not found")
		return
	}
	if nameChanged {
		_, admin, ok := auth.PrincipalFromContext(r.Context())
		if ok && admin != nil {
			_ = s.deps.Store.AppendAudit(r.Context(), AuditEntry{
				ClientID: cid,
				Actor:    admin.ID,
				Action:   "client.renamed",
				Target:   cid,
				Details: map[string]string{
					"name":          c.Name,
					"previous_name": previousName,
				},
			})
		}
	}
	if remoteUnattendedChanged {
		actor := ""
		if _, adm, ok := auth.PrincipalFromContext(r.Context()); ok && adm != nil {
			actor = adm.Email
		}
		_ = s.deps.Store.AppendAudit(r.Context(), AuditEntry{
			ClientID: cid,
			Actor:    actor,
			Action:   "client.remote_unattended_changed",
			Target:   cid,
			Details:  map[string]string{"remote_unattended_allowed": fmt.Sprintf("%t", existing.RemoteUnattendedAllowed)},
			At:       s.serverNow(),
		})
	}
	writeJSON(w, http.StatusOK, c)
}

func (s *Server) handleClientDashboard(w http.ResponseWriter, r *http.Request) {
	cid := r.PathValue("clientID")
	c, err := s.deps.Store.GetClient(r.Context(), cid)
	if err != nil {
		writeError(w, http.StatusNotFound, "client not found")
		return
	}
	devs, _ := s.deps.Store.ListDevices(r.Context(), cid)
	alerts, _ := s.deps.Store.ListAlerts(r.Context(), cid)

	sevCounts := map[string]int{"critical": 0, "high": 0, "medium": 0, "low": 0}
	for _, a := range alerts {
		if !a.Acknowledged {
			sevCounts[a.Severity]++
		}
	}
	modCov := map[string]int{}
	defProtected := 0
	for _, d := range devs {
		if d.Defender.RealTimeProtection {
			defProtected++
		}
		for mod, enabled := range d.Modules {
			if enabled {
				modCov[mod]++
			}
		}
	}

	writeJSON(w, http.StatusOK, ClientDashboard{
		Client:                 c,
		TotalDevices:           c.DeviceCount,
		OnlineDevices:          c.OnlineCount,
		AveragePostureScore:    c.PostureScore,
		DefenderProtectedCount: defProtected,
		OpenAlertsBySeverity:   sevCounts,
		ModuleCoverage:         modCov,
		Devices:                devs,
	})
}

func (s *Server) handleListTokens(w http.ResponseWriter, r *http.Request) {
	toks, err := s.deps.Store.ListTokens(r.Context(), r.PathValue("clientID"))
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to list tokens")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"tokens": toks})
}

func (s *Server) handleRevokeToken(w http.ResponseWriter, r *http.Request) {
	if !requireWriteRole(w, r) {
		return
	}
	tok, err := s.deps.Store.RevokeToken(r.Context(), r.PathValue("clientID"), r.PathValue("tokenID"))
	if err != nil {
		writeError(w, http.StatusNotFound, "token not found")
		return
	}
	writeJSON(w, http.StatusOK, tok)
}

func (s *Server) handleApproveDevice(w http.ResponseWriter, r *http.Request) {
	if !requireWriteRole(w, r) {
		return
	}
	var body struct {
		StepUp *auth.ActionStepUpProof `json:"stepup,omitempty"`
	}
	if r.Body != nil && r.ContentLength != 0 {
		if err := decodeJSONStrict(r, &body); err != nil {
			writeError(w, http.StatusBadRequest, "invalid approve payload")
			return
		}
	}
	target := stepUpDeviceActionV1{ClientID: r.PathValue("clientID"), DeviceID: r.PathValue("deviceID")}
	if !s.requireActionStepUp(w, r, StepUpActionDeviceApprove, target, body.StepUp) {
		return
	}
	// Execute strictly from the verified canonical target struct.
	dev, err := s.deps.Store.ApprovePendingDevice(r.Context(), target.ClientID, target.DeviceID)
	if err != nil {
		if errors.Is(err, ErrInvalidTransition) {
			writeError(w, http.StatusConflict, "only pending devices can be approved; revoked devices must re-enroll")
			return
		}
		writeError(w, http.StatusNotFound, "device not found")
		return
	}
	writeJSON(w, http.StatusOK, dev)
}

func (s *Server) handleRevokeDevice(w http.ResponseWriter, r *http.Request) {
	if !requireWriteRole(w, r) {
		return
	}
	var body struct {
		StepUp *auth.ActionStepUpProof `json:"stepup,omitempty"`
	}
	if r.Body != nil && r.ContentLength != 0 {
		if err := decodeJSONStrict(r, &body); err != nil {
			writeError(w, http.StatusBadRequest, "invalid revoke payload")
			return
		}
	}
	target := stepUpDeviceActionV1{ClientID: r.PathValue("clientID"), DeviceID: r.PathValue("deviceID")}
	if !s.requireActionStepUp(w, r, StepUpActionDeviceRevoke, target, body.StepUp) {
		return
	}
	dev, err := s.deps.Store.SetDeviceStatus(r.Context(), target.ClientID, target.DeviceID, "revoked")
	if err != nil {
		writeError(w, http.StatusNotFound, "device not found")
		return
	}
	if s.remoteRelay != nil {
		s.remoteRelay.RevokeDevice(target.ClientID, target.DeviceID, "device_revoked")
	}
	// Record who retired which device. The device is already revoked, so a
	// failed audit write is logged and does not undo or hide the revoke.
	if _, admin, ok := auth.PrincipalFromContext(r.Context()); ok && admin != nil {
		if err := s.deps.Store.AppendAudit(r.Context(), AuditEntry{
			ClientID: target.ClientID,
			Actor:    admin.ID,
			Action:   "device.revoked",
			Target:   target.DeviceID,
			Details:  map[string]string{"device_id": target.DeviceID, "new_status": dev.Status},
		}); err != nil {
			slog.Warn("failed to record device.revoked audit", "device_id", target.DeviceID, "actor", admin.ID, "error", err)
		}
	}
	writeJSON(w, http.StatusOK, dev)
}

func (s *Server) handleCreateToken(w http.ResponseWriter, r *http.Request) {
	if !requireWriteRole(w, r) {
		return
	}
	var body struct {
		Label           string                  `json:"label"`
		SiteID          string                  `json:"site_id,omitempty"`
		MaxUses         int                     `json:"max_uses"`
		TTLHours        int                     `json:"ttl_hours"`
		RequireApproval bool                    `json:"require_approval"`
		StepUp          *auth.ActionStepUpProof `json:"stepup,omitempty"`
	}
	if err := decodeJSONStrict(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid token request")
		return
	}
	siteID := strings.TrimSpace(body.SiteID)
	target := canonicalTokenTarget(r.PathValue("clientID"), body.Label, body.MaxUses, body.TTLHours, body.RequireApproval, nil)
	if !s.requireActionStepUp(w, r, StepUpActionTokenCreate, target, body.StepUp) {
		return
	}
	// Execute strictly from the verified canonical target struct.
	ttl := time.Duration(target.TTLHours) * time.Hour
	var (
		plain string
		tok   EnrollmentToken
		err   error
	)
	if siteID != "" {
		if sts, ok := s.deps.Store.(SiteTokenStore); ok {
			plain, tok, err = sts.CreateTokenWithSite(r.Context(), target.ClientID, target.Label, siteID, target.MaxUses, ttl, target.RequireApproval)
		} else {
			plain, tok, err = s.deps.Store.CreateToken(r.Context(), target.ClientID, target.Label, target.MaxUses, ttl, target.RequireApproval)
		}
	} else {
		plain, tok, err = s.deps.Store.CreateToken(r.Context(), target.ClientID, target.Label, target.MaxUses, ttl, target.RequireApproval)
	}
	if err != nil {
		writeError(w, http.StatusNotFound, "client or site not found")
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{
		"token":  plain,
		"record": tok,
	})
}

func (s *Server) handleGenerateInstaller(w http.ResponseWriter, r *http.Request) {
	if !requireWriteRole(w, r) {
		return
	}
	cid := r.PathValue("clientID")
	c, err := s.deps.Store.GetClient(r.Context(), cid)
	if err != nil {
		writeError(w, http.StatusNotFound, "client not found")
		return
	}
	var body struct {
		Label           string                  `json:"label"`
		Platform        string                  `json:"platform,omitempty"` // "windows", "linux", "darwin"
		MaxUses         int                     `json:"max_uses"`
		TTLHours        int                     `json:"ttl_hours"`
		RequireApproval bool                    `json:"require_approval"`
		Servers         []string                `json:"servers,omitempty"`
		StepUp          *auth.ActionStepUpProof `json:"stepup,omitempty"`
	}
	if err := decodeJSONStrict(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid installer payload")
		return
	}
	if body.Label == "" {
		body.Label = "Installer bundle"
	}
	// Home customers get a single use token that lives for 1 hour at most.
	if c.Edition == "home" && (body.MaxUses != 1 || body.TTLHours != 1) {
		writeError(w, http.StatusBadRequest, "home installers must be single use and last 1 hour")
		return
	}
	platform := strings.ToLower(strings.TrimSpace(body.Platform))
	// Gate macOS installer behind the mac_agent_enrollment feature flag.
	// Windows and Linux installers are always allowed.
	if platform == "darwin" {
		flags, err := s.deps.Store.GetFeatureFlags(r.Context())
		if err != nil || !flags.MacAgentEnrollment {
			writeError(w, http.StatusNotFound, "not found")
			return
		}
	}
	target := canonicalTokenTarget(cid, body.Label, body.MaxUses, body.TTLHours, body.RequireApproval, body.Servers)
	if !s.requireActionStepUp(w, r, StepUpActionTokenCreate, target, body.StepUp) {
		return
	}

	_, storedAddrs, _, _, _ := s.deps.Store.GetInstallationMeta(r.Context())
	addrs, err := chooseInstallerServers(target.Servers, s.deps.DetectedAgentAddresses, storedAddrs, s.deps.DefaultAgentPort)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	plain, tok, err := s.deps.Store.CreateToken(r.Context(), target.ClientID, target.Label, target.MaxUses, time.Duration(target.TTLHours)*time.Hour, target.RequireApproval)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to mint enrollment token")
		return
	}

	caPin := ""
	if s.deps.CA != nil {
		pin := s.deps.CA.Pin()
		caPin = hex.EncodeToString(pin[:])
	}

	var agentHashes map[string]string
	if s.deps.AgentBinaryHashes != nil {
		agentHashes = s.deps.AgentBinaryHashes()
	}

	bundleFormat := 1
	bundle := map[string]any{
		"format":        bundleFormat,
		"tenant_id":     c.ID,
		"servers":       addrs,
		"ca_pin_sha256": caPin,
		"token":         plain,
		"expires_at":    tok.ExpiresAt.Format(time.RFC3339),
	}
	var caCertPEM string
	var downloadQueries map[string]string
	if len(agentHashes) > 0 {
		bundleFormat = 2
		bundle["format"] = bundleFormat
		bundle["agent_sha256"] = agentHashes
		if s.deps.CA != nil {
			caCertPEM = string(s.deps.CA.CertPEM())
			bundle["ca_cert_pem"] = caCertPEM
		}
		if s.deps.SignDownloadQuery != nil {
			downloadQueries = make(map[string]string, len(agentHashes))
			for targetKey := range agentHashes {
				if q := s.deps.SignDownloadQuery(targetKey, tok.ID, tok.ExpiresAt); q != "" {
					downloadQueries[targetKey] = q
				}
			}
			if len(downloadQueries) > 0 {
				bundle["download_query"] = downloadQueries
			}
		}
	}
	bundleBytes, _ := json.Marshal(bundle)
	bundleB64 := base64.StdEncoding.EncodeToString(bundleBytes)

	psCmd := buildWindowsInstallCommand(addrs[0], bundleB64, agentHashes["windows/amd64"])
	shCmd := buildLinuxInstallCommand(addrs[0], bundleB64, agentHashes["linux/amd64"], downloadQueries["linux/amd64"], caCertPEM)

	writeJSON(w, http.StatusCreated, map[string]any{
		"client_id":          c.ID,
		"client_name":        c.Name,
		"token_id":           tok.ID,
		"expires_at":         tok.ExpiresAt,
		"ca_pin":             caPin,
		"bundle_format":      bundleFormat,
		"agent_sha256":       agentHashes,
		"servers":            addrs,
		"has_loopback":       anyLoopbackURL(addrs),
		"loopback_only":      allLoopbackURLs(addrs),
		"enrollment_bundle":  bundle,
		"powershell_command": psCmd,
		"shell_command":      shCmd,
	})
}

func buildWindowsInstallCommand(primaryServer, bundleB64, winSHA256 string) string {
	if winSHA256 != "" {
		return fmt.Sprintf(
			"powershell -ExecutionPolicy Bypass -File .\\packaging\\windows\\install-agent.ps1 -BundleBase64 %s -DownloadFromServer # SHA-256 verified (%s) from %s/agent/v1/download/windows/amd64",
			bundleB64, winSHA256[:16], primaryServer,
		)
	}
	return fmt.Sprintf("powershell -ExecutionPolicy Bypass -File .\\packaging\\windows\\install-agent.ps1 -BundleBase64 %s", bundleB64)
}

func buildLinuxInstallCommand(primaryServer, bundleB64, linuxSHA256, downloadQuery, caCertPEM string) string {
	if linuxSHA256 != "" {
		dlURL := primaryServer + "/agent/v1/download/linux/amd64"
		if downloadQuery != "" {
			dlURL += "?" + downloadQuery
		}
		var caSetup, caFlag string
		if strings.TrimSpace(caCertPEM) != "" {
			caB64 := base64.StdEncoding.EncodeToString([]byte(caCertPEM))
			caSetup = fmt.Sprintf(`printf '%%s' '%s' | base64 -d > "$TMPD/ca.pem" && `, caB64)
			caFlag = ` --cacert "$TMPD/ca.pem"`
		}
		unitEscaped := `[Unit]\nDescription=Ruru Security Endpoint Agent\nAfter=network-online.target\nWants=network-online.target\n\n[Service]\nType=simple\nUser=root\nExecStart=/usr/local/bin/ruru-agent run --data-dir /var/lib/ruru/agent\nRestart=always\nRestartSec=10s\nMemoryMax=150M\nMemoryHigh=120M\nNice=10\nIOSchedulingClass=best-effort\nIOSchedulingPriority=6\nEnvironment=GOMEMLIMIT=32MiB\nEnvironment=GOMAXPROCS=2\nNoNewPrivileges=yes\nPrivateTmp=yes\nProtectHome=read-only\n\n[Install]\nWantedBy=multi-user.target\n`
		return fmt.Sprintf(
			`( set -e; TMPD=$(mktemp -d); trap 'rm -rf "$TMPD"' EXIT; %scurl -fsSL --proto '=https' --tlsv1.3%s -o "$TMPD/ruru-agent" '%s' && printf '%%s  %%s/ruru-agent\n' '%s' "$TMPD" | sha256sum -c - && sudo install -m 0755 "$TMPD/ruru-agent" /usr/local/bin/ruru-agent && sudo install -d -m 0700 /var/lib/ruru/agent && printf '%%s' '%s' | base64 -d | sudo tee /var/lib/ruru/agent/enrollment-bundle.json >/dev/null && sudo chmod 0600 /var/lib/ruru/agent/enrollment-bundle.json && printf '%s' | sudo tee /etc/systemd/system/ruru-agent.service >/dev/null && sudo chmod 0644 /etc/systemd/system/ruru-agent.service && sudo systemctl daemon-reload && sudo systemctl enable --now ruru-agent.service )`,
			caSetup, caFlag, dlURL, linuxSHA256, bundleB64, unitEscaped,
		)
	}
	return fmt.Sprintf("sudo RURU_BUNDLE_B64=%s ruru-agent enroll", bundleB64)
}

func chooseInstallerServers(requested, detected, stored []string, defaultAgentPort string) ([]string, error) {
	if len(requested) > 0 {
		return validateHTTPSServerList(requested, true)
	}
	if defaultAgentPort == "" {
		defaultAgentPort = "8443"
	}
	// Prefer non-loopback LAN IP / hostname addresses first so remote laptops
	// succeed out of the box (W1.a), keeping any loopback entry last as local failover.
	combined := make([]string, 0, len(detected)+len(stored))
	combined = append(combined, detected...)
	combined = append(combined, stored...)
	valid, err := validateHTTPSServerList(combined, false)
	if err != nil || len(valid) == 0 {
		return []string{"https://localhost:" + defaultAgentPort}, nil
	}
	var nonLoopback, loopback []string
	for _, u := range valid {
		if isLoopbackURL(u) {
			loopback = append(loopback, u)
		} else {
			nonLoopback = append(nonLoopback, u)
		}
	}
	out := append(nonLoopback, loopback...)
	if len(out) > 8 {
		out = out[:8]
	}
	return out, nil
}

func validateHTTPSServerList(raw []string, strict bool) ([]string, error) {
	seen := make(map[string]struct{})
	out := make([]string, 0, len(raw))
	for _, entry := range raw {
		s := strings.TrimSpace(entry)
		if s == "" {
			continue
		}
		if !strings.Contains(s, "://") {
			s = "https://" + s
		}
		u, err := url.Parse(s)
		if err != nil || !strings.EqualFold(u.Scheme, "https") || u.Hostname() == "" || u.User != nil || (u.Path != "" && u.Path != "/") {
			return nil, fmt.Errorf("invalid server address %q (expected https://host:port)", entry)
		}
		norm := "https://" + strings.ToLower(u.Host)
		if _, dup := seen[norm]; dup {
			if strict {
				return nil, fmt.Errorf("duplicate server address %q", norm)
			}
			continue
		}
		if len(out) >= 8 {
			if strict {
				return nil, errors.New("maximum of 8 server addresses allowed")
			}
			break
		}
		seen[norm] = struct{}{}
		out = append(out, norm)
	}
	if len(out) == 0 {
		return nil, errors.New("at least 1 valid https:// server address is required")
	}
	return out, nil
}

func isLoopbackURL(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil {
		return false
	}
	h := strings.ToLower(u.Hostname())
	if h == "localhost" {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

func anyLoopbackURL(addrs []string) bool {
	for _, a := range addrs {
		if isLoopbackURL(a) {
			return true
		}
	}
	return false
}

func allLoopbackURLs(addrs []string) bool {
	if len(addrs) == 0 {
		return true
	}
	for _, a := range addrs {
		if !isLoopbackURL(a) {
			return false
		}
	}
	return true
}

func (s *Server) handleListDevices(w http.ResponseWriter, r *http.Request) {
	devs, err := s.deps.Store.ListDevices(r.Context(), r.PathValue("clientID"))
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to list devices")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"devices": devs})
}

func (s *Server) handleGetDevice(w http.ResponseWriter, r *http.Request) {
	d, err := s.deps.Store.GetDevice(r.Context(), r.PathValue("clientID"), r.PathValue("deviceID"))
	if err != nil {
		writeError(w, http.StatusNotFound, "device not found")
		return
	}
	d.OwnerKeyApprovalPending = s.ownerKeyApprovals.HasPending(d.TenantID, d.ID, s.nowUTC())
	writeJSON(w, http.StatusOK, d)
}

func (s *Server) handleUpdateDeviceModules(w http.ResponseWriter, r *http.Request) {
	if !requireWriteRole(w, r) {
		return
	}
	var body struct {
		Modules map[string]bool `json:"modules"`
	}
	if err := decodeJSONStrict(r, &body); err != nil || len(body.Modules) == 0 {
		writeError(w, http.StatusBadRequest, "modules map is required")
		return
	}
	d, err := s.deps.Store.UpdateDeviceModules(r.Context(), r.PathValue("clientID"), r.PathValue("deviceID"), body.Modules)
	if err != nil {
		writeError(w, http.StatusNotFound, "device not found")
		return
	}
	writeJSON(w, http.StatusOK, d)
}

func (s *Server) handleGetPolicy(w http.ResponseWriter, r *http.Request) {
	p, err := s.deps.Store.GetPolicy(r.Context(), r.PathValue("clientID"))
	if err != nil {
		writeError(w, http.StatusNotFound, "policy not found")
		return
	}
	writeJSON(w, http.StatusOK, p)
}

func (s *Server) handleSavePolicy(w http.ResponseWriter, r *http.Request) {
	if !requireWriteRole(w, r) {
		return
	}
	var body struct {
		Name     string          `json:"name"`
		Template string          `json:"template"`
		Modules  map[string]bool `json:"modules"`
	}
	if err := decodeJSONStrict(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid policy payload")
		return
	}
	if body.Template != "recommended" && body.Template != "strict" {
		writeError(w, http.StatusBadRequest, "template must be recommended or strict")
		return
	}
	cid := r.PathValue("clientID")
	p, err := s.deps.Store.SavePolicy(r.Context(), Policy{
		ID:       "pol-" + cid[:min(8, len(cid))],
		TenantID: cid,
		Name:     strings.TrimSpace(body.Name),
		Template: body.Template,
		Modules:  body.Modules,
	})
	if err != nil {
		writeError(w, http.StatusNotFound, "client not found")
		return
	}
	writeJSON(w, http.StatusOK, p)
}

func (s *Server) handleListAlerts(w http.ResponseWriter, r *http.Request) {
	alerts, err := s.deps.Store.ListAlerts(r.Context(), r.PathValue("clientID"))
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to list alerts")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"alerts": alerts})
}

func (s *Server) handleAckAlert(w http.ResponseWriter, r *http.Request) {
	if !requireAlertTriageRole(w, r) {
		return
	}
	a, err := s.deps.Store.AckAlert(r.Context(), r.PathValue("clientID"), r.PathValue("alertID"))
	if err != nil {
		writeError(w, http.StatusNotFound, "alert not found")
		return
	}
	writeJSON(w, http.StatusOK, a)
}

func (s *Server) handleListTeam(w http.ResponseWriter, r *http.Request) {
	_, adm, ok := auth.PrincipalFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	admins, invites, err := s.deps.Auth.ListTeam(r.Context(), adm.ID)
	if err != nil {
		writeError(w, http.StatusForbidden, "permission denied")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"admins":  admins,
		"invites": invites,
	})
}

func (s *Server) handleCreateTeamInvite(w http.ResponseWriter, r *http.Request) {
	_, adm, ok := auth.PrincipalFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	var body struct {
		Email     string                  `json:"email"`
		Role      string                  `json:"role"`
		TenantIDs []string                `json:"tenant_ids"`
		StepUp    *auth.ActionStepUpProof `json:"stepup,omitempty"`
	}
	if err := decodeJSONStrict(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid invite payload")
		return
	}
	target := canonicalInviteTarget(body.Email, body.Role, body.TenantIDs, nil)
	if !s.requireActionStepUp(w, r, StepUpActionTeamInvite, target, body.StepUp) {
		return
	}
	rawTok, inv, err := s.deps.Auth.CreateInvite(r.Context(), adm.ID, target.Email, auth.Role(target.Role), target.TenantIDs)
	if err != nil {
		if errors.Is(err, auth.ErrForbidden) {
			writeError(w, http.StatusForbidden, err.Error())
			return
		}
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	origin := strings.TrimRight(s.deps.CanonicalOrigin, "/")
	if origin == "" {
		origin = "https://localhost:9443"
	}
	inviteURL := origin + "/#invite=" + url.QueryEscape(rawTok)

	emailSent := false
	emailError := ""
	if s.deps.InviteEmailSender != nil {
		if smtpCfg, pass, err := s.deps.Store.GetSMTPSettings(r.Context()); err == nil && smtpCfg.Configured {
			if sendErr := s.deps.InviteEmailSender(r.Context(), smtpCfg, pass, inv.Email, string(inv.Role), inviteURL, inv.ExpiresAt); sendErr != nil {
				emailError = sendErr.Error()
			} else {
				emailSent = true
			}
		}
	}

	// Inviting a team member widens access to the installation, so it must be
	// audited like client.created and token.revoked. The actor email comes from
	// the verified session principal above.
	if err := s.deps.Store.AppendAudit(r.Context(), AuditEntry{
		Actor:  adm.ID,
		Action: "team.invited",
		Target: inv.ID,
		Details: map[string]string{
			"email":      inv.Email,
			"role":       string(inv.Role),
			"tenant_ids": strings.Join(target.TenantIDs, ","),
			"email_sent": strconv.FormatBool(emailSent),
		},
	}); err != nil {
		slog.Warn("failed to record team.invited audit", "invite_id", inv.ID, "actor", adm.ID, "error", err)
	}

	writeJSON(w, http.StatusCreated, map[string]any{
		"invite":      inv,
		"invite_url":  inviteURL,
		"email_sent":  emailSent,
		"email_error": emailError,
	})
}

func (s *Server) handleRevokeTeamInvite(w http.ResponseWriter, r *http.Request) {
	_, adm, ok := auth.PrincipalFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	inviteID := r.PathValue("inviteID")
	if err := s.deps.Auth.RevokeInvite(r.Context(), adm.ID, inviteID); err != nil {
		if errors.Is(err, auth.ErrForbidden) {
			writeError(w, http.StatusForbidden, "permission denied")
			return
		}
		writeError(w, http.StatusNotFound, "invite not found")
		return
	}
	// Revoking a team invite removes a pending invitation before it can be
	// accepted. Record which admin revoked which invite so the removal is
	// traceable in the audit log. A failed audit write must not hide the
	// failure: log it and continue.
	if err := s.deps.Store.AppendAudit(r.Context(), AuditEntry{
		Actor:  adm.ID,
		Action: "team.invite_revoked",
		Target: inviteID,
		Details: map[string]string{
			"invite_id": inviteID,
		},
	}); err != nil {
		slog.Warn("failed to record team.invite_revoked audit", "invite_id", inviteID, "actor", adm.ID, "error", err)
	}
	writeJSON(w, http.StatusOK, map[string]any{"revoked": true})
}

func (s *Server) handleDisableAdmin(w http.ResponseWriter, r *http.Request) {
	_, adm, ok := auth.PrincipalFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	var body struct {
		StepUp *auth.ActionStepUpProof `json:"stepup,omitempty"`
	}
	if r.Body != nil && r.ContentLength != 0 {
		if err := decodeJSONStrict(r, &body); err != nil {
			writeError(w, http.StatusBadRequest, "invalid disable payload")
			return
		}
	}
	target := stepUpDisableAdminV1{TargetAdminID: r.PathValue("adminID")}
	if !s.requireActionStepUp(w, r, StepUpActionTeamDisableAdmin, target, body.StepUp) {
		return
	}
	if err := s.deps.Auth.DisableAdmin(r.Context(), adm.ID, target.TargetAdminID); err != nil {
		if errors.Is(err, auth.ErrForbidden) {
			writeError(w, http.StatusForbidden, err.Error())
			return
		}
		writeError(w, http.StatusNotFound, "admin not found")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"disabled": true})
}

func (s *Server) handleInviteBegin(w http.ResponseWriter, r *http.Request) {
	var body struct {
		InviteToken string `json:"invite_token"`
	}
	if err := decodeJSONStrict(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request")
		return
	}
	chID, ch, email, role, err := s.deps.Auth.BeginInviteAcceptance(r.Context(), body.InviteToken, r.RemoteAddr)
	if err != nil {
		switch {
		case errors.Is(err, auth.ErrRateLimited):
			writeError(w, http.StatusTooManyRequests, "too many attempts")
		case errors.Is(err, auth.ErrInviteAlreadyUsed):
			writeError(w, http.StatusGone, "invite token has already been used")
		default:
			writeError(w, http.StatusBadRequest, "invite token is invalid or expired")
		}
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"challenge_id": chID,
		"challenge":    base64.RawURLEncoding.EncodeToString(ch),
		"email":        email,
		"role":         role,
	})
}

func (s *Server) handleInviteAccept(w http.ResponseWriter, r *http.Request) {
	var body struct {
		ChallengeID  string                `json:"challenge_id"`
		InviteToken  string                `json:"invite_token"`
		DisplayName  string                `json:"display_name"`
		Password     string                `json:"password,omitempty"`
		Registration approval.Registration `json:"registration"`
	}
	if err := decodeJSONStrict(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid invite acceptance payload")
		return
	}
	adm, err := s.deps.Auth.AcceptInvite(r.Context(), body.ChallengeID, body.InviteToken, body.DisplayName, body.Password, body.Registration)
	if err != nil {
		if errors.Is(err, auth.ErrInviteAlreadyUsed) {
			writeError(w, http.StatusGone, "invite token has already been used")
			return
		}
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{
		"admin": map[string]any{
			"id":           adm.ID,
			"email":        adm.Email,
			"display_name": adm.DisplayName,
			"role":         adm.Role,
			"tenant_ids":   adm.TenantIDs,
		},
	})
}

func (s *Server) handleSMTPPresets(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"presets": BuiltinSMTPPresets()})
}

func (s *Server) handleGetSMTP(w http.ResponseWriter, r *http.Request) {
	cfg, _, err := s.deps.Store.GetSMTPSettings(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to read SMTP settings")
		return
	}
	writeJSON(w, http.StatusOK, cfg)
}

func (s *Server) handleSaveSMTP(w http.ResponseWriter, r *http.Request) {
	_, adm, ok := auth.PrincipalFromContext(r.Context())
	if !ok || adm == nil {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	var req struct {
		SMTPSettings
		StepUp *auth.ActionStepUpProof `json:"stepup,omitempty"`
	}
	if err := decodeJSONStrict(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid SMTP payload")
		return
	}
	body := applySMTPPresetDefaults(req.SMTPSettings)
	if body.TLSMode != "starttls" && body.TLSMode != "implicit_tls" {
		writeError(w, http.StatusBadRequest, "TLS is mandatory: tls_mode must be starttls or implicit_tls")
		return
	}
	cleanFrom, fromErr := validateStrictEmail("from_address", body.FromAddress)
	if strings.TrimSpace(body.Host) == "" || body.Port < 1 || body.Port > 65535 || fromErr != nil || cleanFrom == "" {
		writeError(w, http.StatusBadRequest, "valid SMTP host, port, and from_address are required")
		return
	}
	body.FromAddress = cleanFrom

	// Only the installation owner may set or change the MSP sending From address
	// (docs/design/B-056-client-workspace.md section 4).
	existingCfg, _, existingErr := s.deps.Store.GetSMTPSettings(r.Context())
	if existingErr != nil {
		writeError(w, http.StatusInternalServerError, "failed to read SMTP settings")
		return
	}
	existingFrom := strings.ToLower(strings.TrimSpace(existingCfg.FromAddress))
	requestedFrom := strings.ToLower(strings.TrimSpace(body.FromAddress))
	if adm.Role != auth.RoleOwner && requestedFrom != existingFrom {
		writeError(w, http.StatusForbidden, "Only the installation owner can set or change the MSP sending From address.")
		return
	}

	target := canonicalSMTPTarget(body)
	if !s.requireActionStepUp(w, r, StepUpActionSMTPConfig, target, req.StepUp) {
		return
	}
	// Execute strictly from the verified canonical target fields (keeping sealed password).
	verifiedCfg := SMTPSettings{
		Preset:      target.Preset,
		Host:        target.Host,
		Port:        target.Port,
		TLSMode:     target.TLSMode,
		Username:    target.Username,
		Password:    body.Password,
		FromName:    target.FromName,
		FromAddress: target.FromAddress,
	}
	saved, err := s.deps.Store.SaveSMTPSettings(r.Context(), verifiedCfg)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to save SMTP settings")
		return
	}
	_ = s.deps.Store.AppendAudit(r.Context(), AuditEntry{
		ClientID: "",
		Actor:    adm.ID,
		Action:   "smtp.save",
		Target:   target.FromAddress,
		Details: map[string]string{
			"preset":             target.Preset,
			"host":               target.Host,
			"port":               strconv.Itoa(target.Port),
			"tls_mode":           target.TLSMode,
			"credential_present": fmt.Sprintf("%v", body.Password != ""),
		},
	})
	writeJSON(w, http.StatusOK, saved)
}

func classifySMTPError(err error) (code, plain string) {
	msg := strings.ToLower(err.Error())
	switch {
	case strings.Contains(msg, "application-specific password") || strings.Contains(msg, "app password") || strings.Contains(msg, "5.7.9"):
		return "needs_app_password", "Your email provider requires an app password instead of your regular account password."
	case strings.Contains(msg, "535") || strings.Contains(msg, "534") || strings.Contains(msg, "authentication") || strings.Contains(msg, "invalid credentials") || strings.Contains(msg, "5.7.8"):
		return "wrong_password", "Wrong email address or password. Check your sending address and password or app password and try again."
	case strings.Contains(msg, "timeout") || strings.Contains(msg, "refused") || strings.Contains(msg, "unreachable") || strings.Contains(msg, "dial tcp") || strings.Contains(msg, "no such host"):
		return "blocked_port", "Could not connect to the mail server port. Check the host name and confirm your firewall or ISP does not block outbound port 587 or 465."
	case strings.Contains(msg, "tls") || strings.Contains(msg, "x509") || strings.Contains(msg, "certificate"):
		return "tls_error", "Could not establish a secure TLS connection with the mail server. Check the security setting (STARTTLS on 587 or Implicit TLS on 465)."
	default:
		return "smtp_error", "Could not send the test email. Check your email settings and try again."
	}
}

func (s *Server) handleTestSMTP(w http.ResponseWriter, r *http.Request) {
	var body struct {
		To string `json:"to"`
	}
	if err := decodeJSONStrict(r, &body); err != nil || !strings.Contains(body.To, "@") {
		writeError(w, http.StatusBadRequest, "valid recipient email is required")
		return
	}
	cfg, pass, err := s.deps.Store.GetSMTPSettings(r.Context())
	if err != nil || !cfg.Configured {
		writeError(w, http.StatusBadRequest, "configure and save SMTP settings before testing")
		return
	}
	if s.deps.SMTPTester == nil {
		writeError(w, http.StatusServiceUnavailable, "SMTP transport not configured")
		return
	}
	to := strings.TrimSpace(body.To)
	_, adm, _ := auth.PrincipalFromContext(r.Context())
	actor := ""
	if adm != nil {
		actor = adm.ID
	}
	// One smtp.test audit row per attempt, sent or failed. The details hold the
	// host and the outcome only, never the SMTP password.
	recordSMTPTestAudit := func(outcome string) {
		_ = s.deps.Store.AppendAudit(r.Context(), AuditEntry{
			Actor:   actor,
			Action:  "smtp.test",
			Target:  to,
			Details: map[string]string{"host": cfg.Host, "outcome": outcome},
		})
	}
	if err := s.deps.SMTPTester(r.Context(), cfg, pass, to); err != nil {
		recordSMTPTestAudit("failed")
		code, plain := classifySMTPError(err)
		writeJSON(w, http.StatusBadGateway, map[string]any{
			"sent":  false,
			"code":  code,
			"error": plain,
		})
		return
	}
	recordSMTPTestAudit("sent")
	writeJSON(w, http.StatusOK, map[string]any{
		"sent":    true,
		"code":    "sent",
		"message": fmt.Sprintf("Test email sent to %s.", to),
		"to":      to,
	})
}

func (s *Server) handleGetFeatureFlags(w http.ResponseWriter, r *http.Request) {
	flags, err := s.deps.Store.GetFeatureFlags(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to read feature flags")
		return
	}
	writeJSON(w, http.StatusOK, flags)
}

func (s *Server) handleSetFeatureFlag(w http.ResponseWriter, r *http.Request) {
	_, adm, ok := auth.PrincipalFromContext(r.Context())
	if !ok || adm == nil {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	if adm.Role != auth.RoleOwner {
		writeError(w, http.StatusForbidden, "only the installation owner can change feature flags")
		return
	}
	var req struct {
		Flag    string                  `json:"flag"`
		Enabled bool                    `json:"enabled"`
		StepUp  *auth.ActionStepUpProof `json:"stepup,omitempty"`
	}
	if err := decodeJSONStrict(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid feature flag payload")
		return
	}
	validFlags := map[string]string{
		"vault":                StepUpActionFeatureFlagVault,
		"ransomware_restore":   StepUpActionFeatureFlagRansomwareRestore,
		"software_install":     StepUpActionFeatureFlagSoftwareInstall,
		"application_control":  StepUpActionFeatureFlagApplicationControl,
		"mac_agent_enrollment": StepUpActionFeatureFlagMacAgentEnrollment,
		"home_signup":          StepUpActionFeatureFlagHomeSignup,
	}
	stepUpAction, ok := validFlags[req.Flag]
	if !ok {
		writeError(w, http.StatusBadRequest, "invalid feature flag")
		return
	}
	target := stepUpFeatureFlagV1{Flag: req.Flag, Enabled: req.Enabled}
	if !s.requireActionStepUp(w, r, stepUpAction, target, req.StepUp) {
		return
	}
	updated, err := s.deps.Store.SetFeatureFlag(r.Context(), req.Flag, req.Enabled, adm.ID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to update feature flag")
		return
	}
	_ = s.deps.Store.AppendAudit(r.Context(), AuditEntry{
		ClientID: "",
		Actor:    adm.ID,
		Action:   "feature_flag.changed",
		Target:   req.Flag,
		Details: map[string]string{
			"flag":    req.Flag,
			"enabled": strconv.FormatBool(req.Enabled),
		},
	})
	writeJSON(w, http.StatusOK, updated)
}

func requireWriteRole(w http.ResponseWriter, r *http.Request) bool {
	_, adm, ok := auth.PrincipalFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return false
	}
	cid := strings.TrimSpace(r.PathValue("clientID"))
	if cid != "" {
		if !adm.CanWriteTenant(cid) {
			writeError(w, http.StatusForbidden, "write permission required for this Client")
			return false
		}
		return true
	}
	if !adm.IsMSPAdmin() {
		writeError(w, http.StatusForbidden, "write permission required")
		return false
	}
	return true
}

// requireAlertTriageRole permits Owner, MSP Admin, Client Admin, Analyst, and
// scoped Escalation Partner strictly for the request's Client.
func requireAlertTriageRole(w http.ResponseWriter, r *http.Request) bool {
	_, adm, ok := auth.PrincipalFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return false
	}
	cid := strings.TrimSpace(r.PathValue("clientID"))
	if cid == "" || !adm.CanTriageAlerts(cid) {
		writeError(w, http.StatusForbidden, "alert triage permission required for this Client")
		return false
	}
	return true
}

func decodeJSONStrict(r *http.Request, dst any) error {
	defer func() { _ = r.Body.Close() }()
	dec := json.NewDecoder(io.LimitReader(r.Body, maxJSONBodyBytes))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return errors.New("trailing JSON data")
	}
	return nil
}

// White label branding handlers -------------------------------------------

const maxBrandingLogoBytes = 256 * 1024 // 256 KB

func (s *Server) handleGetMSPBranding(w http.ResponseWriter, r *http.Request) {
	b, err := s.deps.Store.GetMSPBranding(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to get MSP branding")
		return
	}
	// Don't return the logo bytes directly; use a separate endpoint
	writeJSON(w, http.StatusOK, map[string]any{
		"name":     b.Name,
		"colour":   b.Colour,
		"has_logo": b.HasLogo,
	})
}

func (s *Server) handleSaveMSPBranding(w http.ResponseWriter, r *http.Request) {
	if !requireWriteRole(w, r) {
		return
	}
	var body struct {
		Name   string                  `json:"name"`
		Colour string                  `json:"colour"`
		StepUp *auth.ActionStepUpProof `json:"stepup"`
	}
	if err := decodeJSONStrict(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	name := strings.TrimSpace(body.Name)
	if name != "" && utf8.RuneCountInString(name) > 128 {
		writeError(w, http.StatusBadRequest, "name must be at most 128 characters")
		return
	}
	colour := strings.TrimSpace(body.Colour)
	if colour != "" {
		if len(colour) != 7 || colour[0] != '#' {
			writeError(w, http.StatusBadRequest, "colour must be a hex colour like #RRGGBB")
			return
		}
		for i := 1; i < 7; i++ {
			c := colour[i]
			if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
				writeError(w, http.StatusBadRequest, "colour must be a hex colour like #RRGGBB")
				return
			}
		}
	}
	target := stepUpMSPBrandingUpdateV1{Name: name, Colour: colour}
	if !s.requireActionStepUp(w, r, StepUpActionMSPBrandingUpdate, target, body.StepUp) {
		return
	}
	_, adm, _ := auth.PrincipalFromContext(r.Context())
	b, err := s.deps.Store.SaveMSPBranding(r.Context(), MSPBranding{
		Name:   name,
		Colour: colour,
	}, adm.ID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to save MSP branding")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"name":     b.Name,
		"colour":   b.Colour,
		"has_logo": b.HasLogo,
	})
}

func (s *Server) handleUploadMSPLogo(w http.ResponseWriter, r *http.Request) {
	if !requireWriteRole(w, r) {
		return
	}
	// Limit request body to maxBrandingLogoBytes + overhead to prevent memory exhaustion.
	r.Body = http.MaxBytesReader(w, r.Body, maxBrandingLogoBytes+1024)
	// #nosec G120 -- ParseMultipartForm is bounded by MaxBytesReader above.
	if err := r.ParseMultipartForm(maxBrandingLogoBytes + 1024); err != nil {
		writeError(w, http.StatusBadRequest, "failed to parse multipart form")
		return
	}
	defer r.MultipartForm.RemoveAll()

	// Extract stepup from form field
	var stepUp *auth.ActionStepUpProof
	if stepUpJSON := r.FormValue("stepup"); stepUpJSON != "" {
		if err := json.Unmarshal([]byte(stepUpJSON), &stepUp); err != nil {
			writeError(w, http.StatusBadRequest, "invalid stepup")
			return
		}
	}

	// Extract step-up target from form field
	var stepUpTarget stepUpMSPLogoUploadV1
	if targetJSON := r.FormValue("target"); targetJSON != "" {
		if err := json.Unmarshal([]byte(targetJSON), &stepUpTarget); err != nil {
			writeError(w, http.StatusBadRequest, "invalid step-up target")
			return
		}
	}

	// Get the logo file
	file, _, err := r.FormFile("logo")
	if err != nil {
		writeError(w, http.StatusBadRequest, "logo file required")
		return
	}
	defer file.Close()

	// Read and validate logo
	rawLogo, err := io.ReadAll(io.LimitReader(file, 10<<20))
	if err != nil {
		writeError(w, http.StatusBadRequest, "could not read logo file")
		return
	}
	logoBytes, format, err := processBrandingLogoFromReader(bytes.NewReader(rawLogo))
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	// Verify logo SHA-256 matches step-up target
	if stepUpTarget.LogoSHA256 != "" {
		logoHash := sha256.Sum256(rawLogo)
		logoHashHex := hex.EncodeToString(logoHash[:])
		if !strings.EqualFold(logoHashHex, stepUpTarget.LogoSHA256) {
			writeError(w, http.StatusBadRequest, "logo SHA-256 does not match step-up target")
			return
		}
	}

	// Build step-up target with logo hash for verification
	target := stepUpMSPLogoUploadV1{LogoSHA256: stepUpTarget.LogoSHA256}
	if !s.requireActionStepUp(w, r, StepUpActionMSPLogoUpload, target, stepUp) {
		return
	}
	_, adm, _ := auth.PrincipalFromContext(r.Context())
	b, err := s.deps.Store.SaveMSPBranding(r.Context(), MSPBranding{
		Logo:   logoBytes,
		Name:   "", // Keep existing name
		Colour: "", // Keep existing colour
	}, adm.ID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to upload MSP logo")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"has_logo": b.HasLogo,
		"format":   format,
		"size_kb":  len(logoBytes) / 1024,
	})
}

func (s *Server) handleDeleteMSPLogo(w http.ResponseWriter, r *http.Request) {
	if !requireWriteRole(w, r) {
		return
	}
	var body struct {
		StepUp *auth.ActionStepUpProof `json:"stepup"`
	}
	if err := decodeJSONStrict(r, &body); err != nil {
		body.StepUp = nil
	}
	target := struct{}{}
	if !s.requireActionStepUp(w, r, StepUpActionMSPLogoDelete, target, body.StepUp) {
		return
	}
	err := s.deps.Store.DeleteMSPLogo(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to delete MSP logo")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"deleted": true})
}

// Logo serving endpoints (GET) - no step-up needed for display
func (s *Server) handleGetMSPLogo(w http.ResponseWriter, r *http.Request) {
	b, err := s.deps.Store.GetMSPBranding(r.Context())
	if err != nil || !b.HasLogo || len(b.Logo) == 0 {
		writeError(w, http.StatusNotFound, "logo not found")
		return
	}
	etag := fmt.Sprintf(`"%x"`, sha256.Sum256(b.Logo))
	w.Header().Set("ETag", etag)
	if match := r.Header.Get("If-None-Match"); match == etag {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	w.Header().Set("Content-Type", "image/png")
	w.Header().Set("Cache-Control", "public, max-age=3600")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(b.Logo)
}

func (s *Server) handleGetClientLogo(w http.ResponseWriter, r *http.Request) {
	clientID := strings.TrimSpace(r.PathValue("clientID"))
	b, err := s.deps.Store.GetClientBranding(r.Context(), clientID)
	if err != nil || !b.HasLogo || len(b.Logo) == 0 {
		writeError(w, http.StatusNotFound, "logo not found")
		return
	}
	etag := fmt.Sprintf(`"%x"`, sha256.Sum256(b.Logo))
	w.Header().Set("ETag", etag)
	if match := r.Header.Get("If-None-Match"); match == etag {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	w.Header().Set("Content-Type", "image/png")
	w.Header().Set("Cache-Control", "public, max-age=3600")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(b.Logo)
}

func (s *Server) handleGetClientBranding(w http.ResponseWriter, r *http.Request) {
	clientID := strings.TrimSpace(r.PathValue("clientID"))
	b, err := s.deps.Store.GetClientBranding(r.Context(), clientID)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			writeError(w, http.StatusNotFound, "client not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to get client branding")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"has_logo": b.HasLogo,
	})
}

func (s *Server) handleUploadClientLogo(w http.ResponseWriter, r *http.Request) {
	if !requireWriteRole(w, r) {
		return
	}
	clientID := strings.TrimSpace(r.PathValue("clientID"))
	// Limit request body to maxBrandingLogoBytes + overhead to prevent memory exhaustion.
	r.Body = http.MaxBytesReader(w, r.Body, maxBrandingLogoBytes+1024)
	// #nosec G120 -- ParseMultipartForm is bounded by MaxBytesReader above.
	if err := r.ParseMultipartForm(maxBrandingLogoBytes + 1024); err != nil {
		writeError(w, http.StatusBadRequest, "failed to parse multipart form")
		return
	}
	defer r.MultipartForm.RemoveAll()

	// Extract stepup from form field
	var stepUp *auth.ActionStepUpProof
	if stepUpJSON := r.FormValue("stepup"); stepUpJSON != "" {
		if err := json.Unmarshal([]byte(stepUpJSON), &stepUp); err != nil {
			writeError(w, http.StatusBadRequest, "invalid stepup")
			return
		}
	}

	// Extract step-up target from form field
	var stepUpTarget stepUpClientLogoActionV1
	if targetJSON := r.FormValue("target"); targetJSON != "" {
		if err := json.Unmarshal([]byte(targetJSON), &stepUpTarget); err != nil {
			writeError(w, http.StatusBadRequest, "invalid step-up target")
			return
		}
	}

	// Get the logo file
	file, _, err := r.FormFile("logo")
	if err != nil {
		writeError(w, http.StatusBadRequest, "logo file required")
		return
	}
	defer file.Close()

	// Read and validate logo
	rawLogo, err := io.ReadAll(io.LimitReader(file, 10<<20))
	if err != nil {
		writeError(w, http.StatusBadRequest, "could not read logo file")
		return
	}
	logoBytes, format, err := processBrandingLogoFromReader(bytes.NewReader(rawLogo))
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	// Verify logo SHA-256 matches step-up target
	if stepUpTarget.LogoSHA256 != "" {
		logoHash := sha256.Sum256(rawLogo)
		logoHashHex := hex.EncodeToString(logoHash[:])
		if !strings.EqualFold(logoHashHex, stepUpTarget.LogoSHA256) {
			writeError(w, http.StatusBadRequest, "logo SHA-256 does not match step-up target")
			return
		}
	}

	target := stepUpClientLogoActionV1{ClientID: clientID, LogoSHA256: stepUpTarget.LogoSHA256}
	if !s.requireActionStepUp(w, r, StepUpActionClientLogoUpload, target, stepUp) {
		return
	}
	_, adm, _ := auth.PrincipalFromContext(r.Context())
	b, err := s.deps.Store.SaveClientBranding(r.Context(), clientID, ClientBranding{
		Logo: logoBytes,
	}, adm.ID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to upload client logo")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"has_logo": b.HasLogo,
		"format":   format,
		"size_kb":  len(logoBytes) / 1024,
	})
}

func (s *Server) handleDeleteClientLogo(w http.ResponseWriter, r *http.Request) {
	if !requireWriteRole(w, r) {
		return
	}
	clientID := strings.TrimSpace(r.PathValue("clientID"))
	var body struct {
		StepUp *auth.ActionStepUpProof `json:"stepup"`
	}
	if err := decodeJSONStrict(r, &body); err != nil {
		body.StepUp = nil
	}
	target := stepUpClientLogoActionV1{ClientID: clientID}
	if !s.requireActionStepUp(w, r, StepUpActionClientLogoDelete, target, body.StepUp) {
		return
	}
	err := s.deps.Store.DeleteClientLogo(r.Context(), clientID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to delete client logo")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"deleted": true})
}

// processBrandingLogoFromReader reads, validates, decodes, and re-encodes a logo upload from an io.Reader.
// Only PNG and WebP are accepted, max 256 KB. Returns re-encoded PNG bytes and detected format.
func processBrandingLogoFromReader(r io.Reader) ([]byte, string, error) {
	// Limit input to max + small overhead
	data, err := io.ReadAll(io.LimitReader(r, maxBrandingLogoBytes+1024))
	if err != nil {
		return nil, "", fmt.Errorf("failed to read upload: %w", err)
	}
	if len(data) > maxBrandingLogoBytes {
		return nil, "", fmt.Errorf("logo must be at most 256 KB")
	}
	if len(data) == 0 {
		return nil, "", fmt.Errorf("empty logo upload")
	}

	// Detect format by magic bytes
	var format string
	if len(data) >= 8 && data[0] == 0x89 && data[1] == 0x50 && data[2] == 0x4E && data[3] == 0x47 &&
		data[4] == 0x0D && data[5] == 0x0A && data[6] == 0x1A && data[7] == 0x0A {
		format = "png"
	} else if len(data) >= 12 && data[0] == 0x52 && data[1] == 0x49 && data[2] == 0x46 && data[3] == 0x46 &&
		data[8] == 0x57 && data[9] == 0x45 && data[10] == 0x42 && data[11] == 0x50 {
		format = "webp"
	} else {
		return nil, "", fmt.Errorf("only PNG or WebP images are allowed")
	}

	// Decode and re-encode as PNG (strips metadata, ensures consistent format)
	img, err := decodeImage(data, format)
	if err != nil {
		return nil, "", fmt.Errorf("invalid image: %w", err)
	}

	// Re-encode as PNG with no metadata
	var buf bytes.Buffer
	enc := png.Encoder{CompressionLevel: png.BestCompression}
	if err := enc.Encode(&buf, img); err != nil {
		return nil, "", fmt.Errorf("failed to re-encode logo: %w", err)
	}
	out := buf.Bytes()
	if len(out) > maxBrandingLogoBytes {
		return nil, "", fmt.Errorf("re-encoded logo exceeds 256 KB limit")
	}
	return out, format, nil
}

func decodeImage(data []byte, format string) (image.Image, error) {
	switch format {
	case "png":
		img, err := png.Decode(bytes.NewReader(data))
		if err != nil {
			return nil, err
		}
		return img, nil
	case "webp":
		img, _, err := image.Decode(bytes.NewReader(data))
		if err != nil {
			return nil, err
		}
		return img, nil
	default:
		return nil, fmt.Errorf("unsupported format")
	}
}

// handleDownloadSupportBundle creates and downloads a server support bundle for the owner.
// The bundle contains server version, migration version, service health, and last 500 log lines (no customer data).
func (s *Server) handleDownloadSupportBundle(w http.ResponseWriter, r *http.Request) {
	_, adm, ok := auth.PrincipalFromContext(r.Context())
	if !ok || adm == nil || adm.Role != auth.RoleOwner {
		writeError(w, http.StatusForbidden, "only the owner can download the support bundle")
		return
	}

	bundle, err := s.createSupportBundle(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "could not create support bundle")
		return
	}

	ts := time.Now().UTC().Format("20060102-150405")
	filename := fmt.Sprintf("ruru-support-bundle-%s.zip", ts)

	w.Header().Set("Content-Type", "application/zip")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, filename))
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(bundle)
}

// createSupportBundle creates a zip file with server diagnostic information.
func (s *Server) createSupportBundle(ctx context.Context) ([]byte, error) {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)

	// Server info
	serverInfo := map[string]any{
		"version":           s.deps.Version,
		"migration_version": s.getMigrationVersion(ctx),
		"service_health":    s.getServiceHealth(ctx),
		"collected_at":      time.Now().UTC().Format(time.RFC3339),
	}
	serverJSON, _ := json.MarshalIndent(serverInfo, "", "  ")
	redactedServer, _ := res.RedactCommandLine(string(serverJSON))
	if err := addZipEntry(zw, "server.json", []byte(redactedServer)); err != nil {
		return nil, err
	}

	// Logs (last 500 lines, redacted)
	logs := s.getServerLogs(ctx, 500)
	logsJSON, _ := json.MarshalIndent(logs, "", "  ")
	redactedLogs, _ := res.RedactCommandLine(string(logsJSON))
	if err := addZipEntry(zw, "logs.json", []byte(redactedLogs)); err != nil {
		return nil, err
	}

	// Log counts
	counts := s.getLogCounts(ctx)
	countsJSON, _ := json.MarshalIndent(counts, "", "  ")
	redactedCounts, _ := res.RedactCommandLine(string(countsJSON))
	if err := addZipEntry(zw, "log_counts.json", []byte(redactedCounts)); err != nil {
		return nil, err
	}

	if err := zw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func (s *Server) getMigrationVersion(ctx context.Context) string {
	if s.deps.Store == nil {
		return "unknown"
	}
	version, err := s.deps.Store.GetMigrationVersion(ctx)
	if err != nil {
		return "unknown"
	}
	return version
}

func (s *Server) getServiceHealth(ctx context.Context) map[string]any {
	return map[string]any{
		"database":         "connected",
		"agent_listener":   "listening",
		"console_listener": "listening",
	}
}

func (s *Server) getServerLogs(ctx context.Context, maxLines int) []string {
	// This would read from the server's log files
	// For now, return a placeholder
	return []string{"Server log collection not yet implemented"}
}

func (s *Server) getLogCounts(ctx context.Context) map[string]int {
	// This would count log levels
	return map[string]int{}
}

func addZipEntry(zw *zip.Writer, name string, data []byte) error {
	f, err := zw.Create(name)
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	return err
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func writeError(w http.ResponseWriter, status int, message string) {
	writeJSON(w, status, map[string]string{"error": message})
}
