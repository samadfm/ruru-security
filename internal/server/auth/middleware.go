// SPDX-License-Identifier: AGPL-3.0-only
package auth

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"net/http"
	"strings"
	"time"
)

type ctxKey int

const (
	ctxKeySession ctxKey = iota + 1
	ctxKeyAdmin
	ctxKeyHomeSession

	// RequestHeaderName is the required custom header on every state-changing
	// API request (B-005 CSRF defense-in-depth alongside Origin + CSRF token).
	RequestHeaderName  = "X-Ruru-Request"
	RequestHeaderValue = "1"
)

// WithPrincipal returns a child context carrying sess and adm. Used by
// RequireSession middleware and during one-time setup when creating the initial
// Client immediately after creating the Owner account.
func WithPrincipal(ctx context.Context, sess *Session, adm *Admin) context.Context {
	ctx = context.WithValue(ctx, ctxKeySession, sess)
	ctx = context.WithValue(ctx, ctxKeyAdmin, adm)
	return ctx
}

// PrincipalFromContext retrieves the authenticated Session and Admin injected
// by RequireSession middleware.
func PrincipalFromContext(ctx context.Context) (*Session, *Admin, bool) {
	sess, ok1 := ctx.Value(ctxKeySession).(*Session)
	adm, ok2 := ctx.Value(ctxKeyAdmin).(*Admin)
	if !ok1 || !ok2 || sess == nil || adm == nil {
		return nil, nil, false
	}
	return sess, adm, true
}

// BuildSessionCookie builds the strict __Host- session cookie (HttpOnly,
// Secure, SameSite=Strict, Path=/, empty Domain per ADR-032 A.4).
func BuildSessionCookie(rawToken string) *http.Cookie {
	return &http.Cookie{
		Name:     SessionCookieName,
		Value:    rawToken,
		Path:     "/",
		MaxAge:   int(MaxSessionLifetime.Seconds()),
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteStrictMode,
	}
}

// ClearSessionCookie returns an expired __Host- cookie for logout.
func ClearSessionCookie() *http.Cookie {
	return &http.Cookie{
		Name:     SessionCookieName,
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteStrictMode,
	}
}

// CSRFTokenForSession derives a deterministic per-session CSRF token bound to
// the session ID and secret so a token from session A never validates on B.
func CSRFTokenForSession(sess *Session) string {
	if sess == nil || len(sess.CSRFSecret) == 0 {
		return ""
	}
	mac := hmac.New(sha256.New, sess.CSRFSecret)
	mac.Write([]byte("ruru-csrf-v1:"))
	mac.Write([]byte(sess.ID))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

// CSRFTokenForHomeCustomerSession derives a deterministic per-session CSRF token
// for Home customer sessions.
func CSRFTokenForHomeCustomerSession(sess *HomeCustomerSession) string {
	if sess == nil || len(sess.CSRFSecret) == 0 {
		return ""
	}
	mac := hmac.New(sha256.New, sess.CSRFSecret)
	mac.Write([]byte("ruru-csrf-v1:"))
	mac.Write([]byte(sess.ID))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

// RequireSession validates the __Host-ruru_session cookie and enforces CSRF
// token + Origin/Sec-Fetch-Site checks on all state-changing HTTP methods.
func RequireSession(svc *Service, canonicalOrigin string) func(http.Handler) http.Handler {
	var origins []string
	if o := strings.TrimRight(strings.TrimSpace(canonicalOrigin), "/"); o != "" {
		origins = []string{o}
	}
	return RequireSessionWithOrigins(svc, origins)
}

// OIDCCallbackPath is the single exact GET API route exempted from Fetch
// Metadata cross-site navigation blocking so OIDC identity providers can
// redirect the browser back to Ruru (B-016). No other /api/v1/auth/* route is
// exempted, and non-GET or non-navigation requests are still blocked.
const OIDCCallbackPath = "/api/v1/auth/oidc/callback"

// FetchMetadataMiddleware enforces a Fetch Metadata resource isolation policy (B-005):
//   - Sec-Fetch-Site: same-origin or none -> allowed.
//   - Sec-Fetch-Site: cross-site or same-site (or unknown) -> rejected (403),
//     EXCEPT top-level GET document navigations (Sec-Fetch-Mode: navigate and
//     Sec-Fetch-Dest: document) when allowTopLevelConsoleNav is true (console HTML)
//     OR on the exact OIDC callback path GET /api/v1/auth/oidc/callback (B-016).
//   - On every other /api route, cross-site and same-site requests are always rejected.
func FetchMetadataMiddleware(allowTopLevelConsoleNav bool) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if !allowFetchMetadata(r, allowTopLevelConsoleNav) {
				http.Error(w, "request blocked by Fetch Metadata isolation policy", http.StatusForbidden)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

func allowFetchMetadata(r *http.Request, allowTopLevelConsoleNav bool) bool {
	site := strings.ToLower(strings.TrimSpace(r.Header.Get("Sec-Fetch-Site")))
	if site == "" || site == "same-origin" || site == "none" {
		return true
	}
	if r.Method == http.MethodGet && (site == "cross-site" || site == "same-site") {
		mode := strings.ToLower(strings.TrimSpace(r.Header.Get("Sec-Fetch-Mode")))
		dest := strings.ToLower(strings.TrimSpace(r.Header.Get("Sec-Fetch-Dest")))
		if mode == "navigate" && dest == "document" {
			if allowTopLevelConsoleNav {
				return true
			}
			if r.URL != nil && r.URL.Path == OIDCCallbackPath && r.URL.RawPath == "" {
				return true
			}
		}
	}
	return false
}

// RequireRequestOriginAndHeader enforces B-005 state-changing request rules on
// all /api routes (both pre-auth and authenticated): every POST, PUT, PATCH, or
// DELETE request must carry BOTH an exact Origin in allowedOrigins AND the
// custom header X-Ruru-Request: 1. Missing Origin (including when Sec-Fetch-Site
// is also missing) is strictly rejected.
func RequireRequestOriginAndHeader(allowedOrigins []string) func(http.Handler) http.Handler {
	allowed := normalizeAllowedOrigins(allowedOrigins)
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if isMutatingMethod(r.Method) {
				if !verifyOriginAndCustomHeader(r, allowed) {
					http.Error(w, "request origin or custom header validation failed", http.StatusForbidden)
					return
				}
			}
			next.ServeHTTP(w, r)
		})
	}
}

func normalizeAllowedOrigins(allowedOrigins []string) map[string]struct{} {
	allowed := make(map[string]struct{}, len(allowedOrigins))
	for _, raw := range allowedOrigins {
		if o := strings.TrimRight(strings.TrimSpace(raw), "/"); o != "" {
			allowed[o] = struct{}{}
		}
	}
	return allowed
}

// RequireSessionWithOrigins validates the __Host-ruru_session cookie and
// enforces CSRF token + exact Origin allowlist + X-Ruru-Request: 1 + Fetch
// Metadata checks on all state-changing HTTP methods (B-005, B-012).
func RequireSessionWithOrigins(svc *Service, allowedOrigins []string) func(http.Handler) http.Handler {
	allowed := normalizeAllowedOrigins(allowedOrigins)
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			cookie, err := r.Cookie(SessionCookieName)
			if err != nil || strings.TrimSpace(cookie.Value) == "" {
				http.Error(w, "authentication required", http.StatusUnauthorized)
				return
			}
			sess, adm, err := svc.AuthenticateSession(r.Context(), cookie.Value)
			if err != nil {
				http.Error(w, "session expired or invalid", http.StatusUnauthorized)
				return
			}

			if isMutatingMethod(r.Method) {
				if !verifyCSRFAndOrigin(r, sess, allowed) {
					http.Error(w, "CSRF validation failed", http.StatusForbidden)
					return
				}
			}

			// Enforce mfa_setup_only sessions at the Go middleware layer:
			// accounts requiring MFA enrollment may only call MFA setup, /auth/me, and logout.
			if (sess.MFASetupOnly || adm.MustReenrolMFA) && !isAllowedDuringMFASetup(r.URL.Path) {
				http.Error(w, "MFA setup required before accessing this route", http.StatusForbidden)
				return
			}

			ctx := context.WithValue(r.Context(), ctxKeySession, sess)
			ctx = context.WithValue(ctx, ctxKeyAdmin, adm)
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}

func isAllowedDuringMFASetup(path string) bool {
	if path == "/api/v1/auth/me" || path == "/api/v1/auth/logout" {
		return true
	}
	return strings.HasPrefix(path, "/api/v1/auth/mfa/")
}

// RequireMSPScope guards /api/msp/v1 routes strictly to Owner and MSP Admins,
// ensuring Client portal admins, Technicians, and MSP Read Only can never invoke MSP handlers.
func RequireMSPScope() func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, adm, ok := PrincipalFromContext(r.Context())
			if !ok {
				http.Error(w, "authentication required", http.StatusUnauthorized)
				return
			}
			if !adm.IsMSPAdmin() {
				http.Error(w, "MSP admin scope required", http.StatusForbidden)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

// RequireClientScope guards the dedicated /api/client/v1 route group,
// verifying the authenticated admin is authorized for the requested tenant ID.
func RequireClientScope(extractTenantID func(*http.Request) string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, adm, ok := PrincipalFromContext(r.Context())
			if !ok {
				http.Error(w, "authentication required", http.StatusUnauthorized)
				return
			}
			if extractTenantID == nil {
				http.Error(w, "tenant extractor misconfigured", http.StatusForbidden)
				return
			}
			tid := strings.TrimSpace(extractTenantID(r))
			if tid == "" || !adm.CanAccessTenant(tid) {
				http.Error(w, "tenant access denied", http.StatusForbidden)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

// RequireClientScopeWithRole guards Client-scoped routes and requires the admin
// to hold at least the minimum role for the requested tenant.
func RequireClientScopeWithRole(extractTenantID func(*http.Request) string, minRole Role) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, adm, ok := PrincipalFromContext(r.Context())
			if !ok {
				http.Error(w, "authentication required", http.StatusUnauthorized)
				return
			}
			if extractTenantID == nil {
				http.Error(w, "tenant extractor misconfigured", http.StatusForbidden)
				return
			}
			tid := strings.TrimSpace(extractTenantID(r))
			if tid == "" {
				http.Error(w, "tenant access denied", http.StatusForbidden)
				return
			}
			tenantRole, ok := adm.RoleForTenant(tid)
			if !ok {
				http.Error(w, "tenant access denied", http.StatusForbidden)
				return
			}
			// Check if role meets minimum requirement.
			// Role hierarchy (highest to lowest): owner > msp_admin > client_admin > technician/analyst > escalation_partner > viewer > client_read_only > none
			if !roleMeetsMinimum(tenantRole, minRole) {
				http.Error(w, "insufficient role for this action", http.StatusForbidden)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

// roleMeetsMinimum returns true if haveRole is at least as privileged as minRole
// within the same scope (installation or client).
func roleMeetsMinimum(haveRole, minRole Role) bool {
	// Installation-wide roles (highest to lowest)
	installRank := map[Role]int{
		RoleOwner:       4,
		RoleMSPAdmin:    3,
		RoleTechnician:  2,
		RoleMSPReadOnly: 1,
		RoleNone:        0,
	}
	// Client-scoped roles (highest to lowest)
	clientRank := map[Role]int{
		RoleClientAdmin:       4,
		RoleAnalyst:           3,
		RoleEscalationPartner: 2,
		RoleViewer:            1,
		RoleClientReadOnly:    0,
		RoleNone:              0,
	}
	if hr, ok := installRank[haveRole]; ok {
		if mr, ok := installRank[minRole]; ok {
			return hr >= mr
		}
	}
	if hr, ok := clientRank[haveRole]; ok {
		if mr, ok := clientRank[minRole]; ok {
			return hr >= mr
		}
	}
	return false
}

// RequireFreshWebAuthn blocks sensitive pages/actions unless the session passed
// a WebAuthn ceremony within maxAge (ADR-032 A.4).
func RequireFreshWebAuthn(maxAge time.Duration, now func() time.Time) func(http.Handler) http.Handler {
	if maxAge <= 0 {
		maxAge = DefaultFreshWebAuthnAge
	}
	if now == nil {
		now = time.Now
	}
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			sess, _, ok := PrincipalFromContext(r.Context())
			if !ok {
				http.Error(w, "authentication required", http.StatusUnauthorized)
				return
			}
			if now().UTC().Sub(sess.FreshWebAuthnAt) > maxAge {
				http.Error(w, "fresh WebAuthn verification required", http.StatusPreconditionRequired)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

func isMutatingMethod(method string) bool {
	switch method {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		return false
	default:
		return true
	}
}

func verifyOriginAndCustomHeader(r *http.Request, allowedOrigins map[string]struct{}) bool {
	// 1. Custom header X-Ruru-Request: 1 required on every mutating API request (B-005).
	if strings.TrimSpace(r.Header.Get(RequestHeaderName)) != RequestHeaderValue {
		return false
	}
	// 2. Fetch Metadata check: reject any non same-origin/none value.
	fetchSite := strings.ToLower(strings.TrimSpace(r.Header.Get("Sec-Fetch-Site")))
	if fetchSite != "" && fetchSite != "same-origin" && fetchSite != "none" {
		return false
	}
	// 3. Exact Origin header REQUIRED on every mutating request (never passes when
	//    Origin is missing or when both Origin and Sec-Fetch-Site are missing).
	origin := strings.TrimRight(strings.TrimSpace(r.Header.Get("Origin")), "/")
	if origin == "" {
		return false
	}
	if len(allowedOrigins) > 0 {
		if _, ok := allowedOrigins[origin]; !ok {
			return false
		}
	}
	return true
}

func verifyCSRFAndOrigin(r *http.Request, sess *Session, allowedOrigins map[string]struct{}) bool {
	if !verifyOriginAndCustomHeader(r, allowedOrigins) {
		return false
	}
	got := strings.TrimSpace(r.Header.Get(CSRFHeaderName))
	want := CSRFTokenForSession(sess)
	if got == "" || want == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(got), []byte(want)) == 1
}

func verifyCSRFAndOriginForHomeCustomer(r *http.Request, sess *HomeCustomerSession, allowedOrigins map[string]struct{}) bool {
	if !verifyOriginAndCustomHeader(r, allowedOrigins) {
		return false
	}
	got := strings.TrimSpace(r.Header.Get(CSRFHeaderName))
	want := CSRFTokenForHomeCustomerSession(sess)
	if got == "" || want == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(got), []byte(want)) == 1
}

// RequireHomeCustomerSession validates the __Host-ruru_home_session cookie for Home customers.
// This is separate from admin sessions and scoped to a single Home tenant.
func RequireHomeCustomerSession(svc *Service, allowedOrigins []string) func(http.Handler) http.Handler {
	allowed := normalizeAllowedOrigins(allowedOrigins)
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			cookie, err := r.Cookie(HomeSessionCookieName)
			if err != nil || strings.TrimSpace(cookie.Value) == "" {
				http.Error(w, "authentication required", http.StatusUnauthorized)
				return
			}
			sess, tenantID, err := svc.AuthenticateHomeCustomerSession(r.Context(), cookie.Value)
			if err != nil {
				http.Error(w, "session expired or invalid", http.StatusUnauthorized)
				return
			}

			if isMutatingMethod(r.Method) {
				if !verifyCSRFAndOriginForHomeCustomer(r, sess, allowed) {
					http.Error(w, "CSRF validation failed", http.StatusForbidden)
					return
				}
			}

			// Set tenant_id context for RLS policies
			ctx := context.WithValue(r.Context(), ctxKeyHomeSession, sess)
			ctx = context.WithValue(ctx, ctxKeyAdmin, &Admin{ID: tenantID, Role: RoleClientAdmin, TenantIDs: []string{tenantID}})
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}
