// SPDX-License-Identifier: AGPL-3.0-only
package api

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	agentenroll "github.com/ruru-security/ruru/internal/agent/enroll"
	"github.com/ruru-security/ruru/internal/approval"
	"github.com/ruru-security/ruru/internal/server/auth"
	serverenroll "github.com/ruru-security/ruru/internal/server/enroll"
	"github.com/ruru-security/ruru/internal/server/setup"
)

// rawPathRequest constructs an *http.Request preserving raw non-canonical paths
// (double slashes, dot segments, %2F/%2f encoded slashes, semicolons) without
// Go's url.Parse or httptest.NewRequest silently cleaning them away.
func rawPathRequest(method, rawTarget string, body []byte) *http.Request {
	var rBody *bytes.Reader
	if body != nil {
		rBody = bytes.NewReader(body)
	} else {
		rBody = bytes.NewReader(nil)
	}
	req := httptest.NewRequest(method, "/", rBody)
	decodedPath, err := url.PathUnescape(rawTarget)
	if err != nil {
		decodedPath = rawTarget
	}
	req.URL = &url.URL{
		Path:    decodedPath,
		RawPath: rawTarget,
	}
	req.RequestURI = rawTarget
	return req
}

// buildPathVariants generates all 6 R7 (ScreenConnect CVE-2024-1709 class) path
// variant families for a canonical route:
//  1. trailing slash
//  2. double slash
//  3. case variations
//  4. URL-encoded slash (%2F and %2f)
//  5. dot segments (/./, /../, trailing /. and /..)
//  6. semicolon parameters (;param=1)
func buildPathVariants(canonical string) []struct {
	kind string
	path string
} {
	parts := strings.Split(strings.TrimPrefix(canonical, "/"), "/")
	var out []struct {
		kind string
		path string
	}
	out = append(out,
		struct{ kind, path string }{"trailing-slash", canonical + "/"},
		struct{ kind, path string }{"double-slash-leading", "/" + canonical},
		struct{ kind, path string }{"double-slash-mid", strings.Replace(canonical, "/api/v1/", "/api/v1//", 1)},
		struct{ kind, path string }{"upper-case", strings.ToUpper(canonical)},
		struct{ kind, path string }{"mixed-case", strings.Replace(canonical, "/api/v1/", "/API/V1/", 1)},
		struct{ kind, path string }{"encoded-slash-upper", strings.Replace(canonical, "/api/v1/", "/api/v1%2F", 1)},
		struct{ kind, path string }{"encoded-slash-lower", canonical + "%2f"},
		struct{ kind, path string }{"double-encoded-percent-a6", strings.Replace(canonical, "/api/v1/", "/api/v1%252F", 1)},
		struct{ kind, path string }{"encoded-nul-a6", canonical + "%00"},
		struct{ kind, path string }{"dot-self", strings.Replace(canonical, "/api/v1/", "/api/v1/./", 1)},
		struct{ kind, path string }{"dot-parent", strings.Replace(canonical, "/api/v1/", "/api/v1/auth/../", 1)},
		struct{ kind, path string }{"dot-trailing", canonical + "/."},
		struct{ kind, path string }{"dot-parent-trailing", canonical + "/.."},
		struct{ kind, path string }{"semicolon-end", canonical + ";foo=bar"},
		struct{ kind, path string }{"semicolon-mid", strings.Replace(canonical, "/api/v1/", "/api/v1;x=1/", 1)},
	)
	if len(parts) >= 3 {
		lastIdx := len(parts) - 1
		// Encoded slash right before the last segment (e.g. /api/v1/setup%2Fcomplete).
		encBeforeLast := "/" + strings.Join(parts[:lastIdx], "/") + "%2F" + parts[lastIdx]
		// Semicolon right before the last segment (e.g. /api/v1/setup;a=1/complete).
		semiBeforeLast := "/" + strings.Join(parts[:lastIdx], "/") + ";a=1/" + parts[lastIdx]
		// Capitalised final segment (e.g. /api/v1/setup/Complete).
		capLast := "/" + strings.Join(parts[:lastIdx], "/") + "/" + strings.ToUpper(parts[lastIdx][:1]) + parts[lastIdx][1:]
		out = append(out,
			struct{ kind, path string }{"encoded-slash-last", encBeforeLast},
			struct{ kind, path string }{"semicolon-before-last", semiBeforeLast},
			struct{ kind, path string }{"case-last-segment", capLast},
		)
	}
	return out
}

// TestR7SetupPathVariantsCannotReopenAfterCompletion verifies that once initial
// setup is completed (setup_done = true), NO path variant of /api/v1/setup/*
// (trailing slash, double slash, case, %2F/%2f, dot segments, semicolon params)
// can reopen setup or register a second owner, even if the caller replays the
// original bootstrap code and valid same-origin headers.
func TestR7SetupPathVariantsCannotReopenAfterCompletion(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	rp := approval.RelyingParty{ID: "localhost", Origin: "https://localhost:9443"}
	authStore := auth.NewMemStore()
	authSvc, err := auth.NewService(auth.Config{RP: rp, Store: authStore})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	store := NewMemStore()
	gate, bootstrapCode, err := setup.NewGate(ctx, store, nil, setup.Config{})
	if err != nil {
		t.Fatalf("NewGate: %v", err)
	}
	srv, err := NewServer(Dependencies{
		CanonicalOrigin: rp.Origin,
		AllowedOrigins:  []string{rp.Origin},
		Store:           store,
		SetupGate:       gate,
		Auth:            authSvc,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	// 1. Complete legitimate initial setup first.
	beginReq := httptest.NewRequest(http.MethodPost, "/api/v1/setup/register/begin", strings.NewReader(`{"email":"owner@ruru.nz"}`))
	beginReq.Header.Set("Origin", rp.Origin)
	beginReq.Header.Set("Sec-Fetch-Site", "same-origin")
	beginReq.Header.Set("X-Ruru-Request", "1")
	beginReq.Header.Set(setup.BootstrapHeaderName, bootstrapCode)
	beginRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(beginRec, beginReq)
	if beginRec.Code != http.StatusOK {
		t.Fatalf("initial setup begin status = %d (%s)", beginRec.Code, beginRec.Body.String())
	}
	var beginResp struct {
		ChallengeID string `json:"challenge_id"`
		Challenge   string `json:"challenge"`
	}
	if err := json.Unmarshal(beginRec.Body.Bytes(), &beginResp); err != nil {
		t.Fatalf("decode begin resp: %v", err)
	}

	ownerKey := newAPITestKey(t, "r7-owner")
	completeBody, _ := json.Marshal(map[string]any{
		"installation_name":    "Ruru Lab",
		"server_addresses":     []string{"https://localhost:8443"},
		"owner_email":          "owner@ruru.nz",
		"owner_name":           "Owner",
		"challenge_id":         beginResp.ChallengeID,
		"registration":         ownerKey.register(t, beginResp.Challenge, rp),
		"first_client_name":    "Home",
		"first_client_is_self": true,
	})
	compReq := httptest.NewRequest(http.MethodPost, "/api/v1/setup/complete", bytes.NewReader(completeBody))
	compReq.Header.Set("Origin", rp.Origin)
	compReq.Header.Set("Sec-Fetch-Site", "same-origin")
	compReq.Header.Set("X-Ruru-Request", "1")
	compReq.Header.Set(setup.BootstrapHeaderName, bootstrapCode)
	compRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(compRec, compReq)
	if compRec.Code != http.StatusCreated {
		t.Fatalf("initial setup complete status = %d (%s)", compRec.Code, compRec.Body.String())
	}

	// Snapshot state after setup completion.
	clientsBefore, _ := store.ListClients(ctx)
	adminsBefore, _ := authStore.ListAdmins(ctx)

	// 2. Attack every setup path variant (canonical + all 6 R7 classes) with old bootstrap code.
	setupTargets := []string{
		"/api/v1/setup/register/begin",
		"/api/v1/setup/complete",
		"/api/v1/setup",
	}
	attackPayload := []byte(`{"email":"attacker@evil.example"}`)
	for _, base := range setupTargets {
		// Canonical path must be closed (410 or 404).
		req := rawPathRequest(http.MethodPost, base, attackPayload)
		req.Header.Set("Origin", rp.Origin)
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		req.Header.Set("X-Ruru-Request", "1")
		req.Header.Set(setup.BootstrapHeaderName, bootstrapCode)
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		if rec.Code >= 200 && rec.Code < 400 {
			t.Fatalf("SECURITY FAILURE: canonical setup route %s returned %d after setup_done=true", base, rec.Code)
		}

		for _, v := range buildPathVariants(base) {
			for _, method := range []string{http.MethodPost, http.MethodGet} {
				vReq := rawPathRequest(method, v.path, attackPayload)
				vReq.Header.Set("Origin", rp.Origin)
				vReq.Header.Set("Sec-Fetch-Site", "same-origin")
				vReq.Header.Set("X-Ruru-Request", "1")
				vReq.Header.Set(setup.BootstrapHeaderName, bootstrapCode)
				vRec := httptest.NewRecorder()
				srv.Handler().ServeHTTP(vRec, vReq)
				if vRec.Code >= 200 && vRec.Code < 400 {
					t.Fatalf("SECURITY FAILURE: setup variant [%s] %s %q returned %d (body=%s)",
						v.kind, method, v.path, vRec.Code, vRec.Body.String())
				}
			}
		}
	}

	// Verify zero store mutations occurred.
	done, _ := store.IsSetupDone(ctx)
	if !done {
		t.Fatal("setup_done flipped to false after path variant probes")
	}
	clientsAfter, _ := store.ListClients(ctx)
	adminsAfter, _ := authStore.ListAdmins(ctx)
	if len(clientsAfter) != len(clientsBefore) || len(adminsAfter) != len(adminsBefore) {
		t.Fatalf("setup variant mutated state: clients %d->%d admins %d->%d",
			len(clientsBefore), len(clientsAfter), len(adminsBefore), len(adminsAfter))
	}
}

// TestR7SensitiveRoutesPathVariantsCannotBypassAuthOrRBAC tests every sensitive
// API route across all 6 R7 path variant classes for both unauthenticated callers
// and a cross-tenant viewer, proving zero auth or RBAC bypasses and zero 3xx
// redirects on non-canonical paths.
func TestR7SensitiveRoutesPathVariantsCannotBypassAuthOrRBAC(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	rp := approval.RelyingParty{ID: "localhost", Origin: "https://localhost:9443"}
	authStore := auth.NewMemStore()
	authSvc, err := auth.NewService(auth.Config{RP: rp, Store: authStore})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	store := NewMemStore()
	ca, err := serverenroll.NewCA("R7 Test CA", time.Now().UTC())
	if err != nil {
		t.Fatalf("NewCA: %v", err)
	}
	srv, err := NewServer(Dependencies{
		CanonicalOrigin: rp.Origin,
		AllowedOrigins:  []string{rp.Origin},
		Store:           store,
		Auth:            authSvc,
		CA:              ca,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	// Seed an owner, two clients (Client A = target, Client B = viewer's only client),
	// a device on Client A, and a Client B viewer session.
	ownerKey := newAPITestKey(t, "r7-owner-2")
	regID, regCh, _ := authSvc.BeginPasskeyRegistration(ctx, "owner@ruru.nz", "127.0.0.1:4100")
	owner, _, err := authSvc.CreateOwner(ctx, regID, "owner@ruru.nz", "Owner", "", ownerKey.register(t, base64.RawURLEncoding.EncodeToString(regCh), rp))
	if err != nil {
		t.Fatalf("CreateOwner: %v", err)
	}
	clientA, err := store.CreateClient(ctx, Client{Name: "Client A"})
	if err != nil {
		t.Fatalf("CreateClient A: %v", err)
	}
	clientB, err := store.CreateClient(ctx, Client{Name: "Client B"})
	if err != nil {
		t.Fatalf("CreateClient B: %v", err)
	}
	devA := Device{
		ID:       "dev-a-1",
		TenantID: clientA.ID,
		Hostname: "CLIENT-A-PC",
		Status:   "pending",
	}
	if err := store.UpsertDevice(ctx, devA); err != nil {
		t.Fatalf("UpsertDevice: %v", err)
	}

	// Create a Client B viewer admin via invite and sign in.
	viewerKey := newAPITestKey(t, "r7-viewer-b")
	invTok, _, err := authSvc.CreateInvite(ctx, owner.ID, "viewer@clientb.nz", auth.RoleViewer, []string{clientB.ID})
	if err != nil {
		t.Fatalf("CreateInvite viewer: %v", err)
	}
	vRegID, vRegCh, _, _, err := authSvc.BeginInviteAcceptance(ctx, invTok, "127.0.0.1:4101")
	if err != nil {
		t.Fatalf("BeginInviteAcceptance viewer: %v", err)
	}
	viewerAdmin, err := authSvc.AcceptInvite(ctx, vRegID, invTok, "Viewer B", "", viewerKey.register(t, base64.RawURLEncoding.EncodeToString(vRegCh), rp))
	if err != nil {
		t.Fatalf("AcceptInvite viewer: %v", err)
	}
	vLogID, vLogCh, _ := authSvc.BeginPasskeyLogin(ctx, viewerAdmin.Email, "127.0.0.1:4102")
	viewerTok, viewerSess, err := authSvc.CompletePasskeyLogin(ctx, vLogID, viewerAdmin.Email, "", viewerKey.assert(t, base64.RawURLEncoding.EncodeToString(vLogCh), rp), "127.0.0.1:4102")
	if err != nil {
		t.Fatalf("CompletePasskeyLogin viewer: %v", err)
	}
	viewerCSRF := auth.CSRFTokenForSession(viewerSess)

	sensitiveRoutes := []struct {
		method        string
		path          string
		viewerBlocked bool // true when Client B viewer must ALSO be blocked on canonical & variants
	}{
		{http.MethodGet, "/api/v1/auth/me", false},
		{http.MethodGet, "/api/v1/auth/sessions", false},
		{http.MethodGet, "/api/v1/account/security", false},
		{http.MethodPost, "/api/v1/account/password", false},
		{http.MethodPost, "/api/v1/account/recovery-codes/regenerate", false},
		{http.MethodGet, "/api/v1/team", false},
		{http.MethodPost, "/api/v1/team/invites", true},
		{http.MethodPatch, "/api/v1/team/" + owner.ID + "/role", true},
		{http.MethodPost, "/api/v1/team/" + owner.ID + "/disable", true},
		{http.MethodGet, "/api/v1/dashboards/installation", true},
		{http.MethodGet, "/api/v1/clients", false},
		{http.MethodPost, "/api/v1/clients", true},
		{http.MethodGet, "/api/v1/settings/smtp", true},
		{http.MethodPut, "/api/v1/settings/smtp", true},
		{http.MethodPut, "/api/v1/settings/oidc", true},
		{http.MethodGet, "/api/v1/clients/" + clientA.ID + "/tokens", true},
		{http.MethodPost, "/api/v1/clients/" + clientA.ID + "/tokens", true},
		{http.MethodPost, "/api/v1/clients/" + clientA.ID + "/installer", true},
		{http.MethodPost, "/api/v1/clients/" + clientA.ID + "/devices/" + devA.ID + "/approve", true},
		{http.MethodPost, "/api/v1/clients/" + clientA.ID + "/devices/" + devA.ID + "/revoke", true},
		{http.MethodPut, "/api/v1/clients/" + clientA.ID + "/policies", true},
	}

	dummyBody := []byte(`{"name":"Evil","role":"owner","label":"Bypass"}`)
	testedVariants := 0

	for _, rt := range sensitiveRoutes {
		// (A) Unauthenticated caller MUST be denied on canonical + EVERY path variant.
		checkDenied := func(label, path string, withViewerAuth bool) {
			req := rawPathRequest(rt.method, path, dummyBody)
			req.Header.Set("Origin", rp.Origin)
			req.Header.Set("Sec-Fetch-Site", "same-origin")
			req.Header.Set("X-Ruru-Request", "1")
			if withViewerAuth {
				req.AddCookie(auth.BuildSessionCookie(viewerTok))
				req.Header.Set(auth.CSRFHeaderName, viewerCSRF)
			}
			rec := httptest.NewRecorder()
			srv.Handler().ServeHTTP(rec, req)
			if rec.Code >= 200 && rec.Code < 400 {
				t.Fatalf("SECURITY FAILURE (%s): %s %q returned %d (body=%s)",
					label, rt.method, path, rec.Code, rec.Body.String())
			}
		}

		checkDenied("unauth-canonical", rt.path, false)
		if rt.viewerBlocked {
			checkDenied("viewerB-canonical", rt.path, true)
		}
		for _, v := range buildPathVariants(rt.path) {
			testedVariants++
			checkDenied("unauth-"+v.kind, v.path, false)
			if rt.viewerBlocked {
				checkDenied("viewerB-"+v.kind, v.path, true)
			}
		}
	}
	if testedVariants < 200 {
		t.Fatalf("expected thorough variant coverage, got only %d", testedVariants)
	}

	// Verify Client A device is still pending and no extra clients/tokens were created.
	gotDev, err := store.GetDevice(ctx, clientA.ID, devA.ID)
	if err != nil || gotDev.Status != "pending" {
		t.Fatalf("Client A device mutated by path variants: status=%q err=%v", gotDev.Status, err)
	}
	clientsAfter, _ := store.ListClients(ctx)
	if len(clientsAfter) != 2 {
		t.Fatalf("client count mutated by path variants: got %d, want 2", len(clientsAfter))
	}
}

// TestB007B008InstallerBundleFormat2RoundTrip verifies that handleGenerateInstaller
// embeds ca_cert_pem and signed download_query into format 2 bundles and that the
// agent bundle parser validates the SPKI pin match cleanly.
func TestB007B008InstallerBundleFormat2RoundTrip(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	rp := approval.RelyingParty{ID: "localhost", Origin: "https://localhost:9443"}
	authSvc, err := auth.NewService(auth.Config{RP: rp, Store: auth.NewMemStore()})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	store := NewMemStore()
	ca, err := serverenroll.NewCA("Bundle Format 2 CA", time.Now().UTC())
	if err != nil {
		t.Fatalf("NewCA: %v", err)
	}
	wantWinSHA := strings.Repeat("ab", 32)
	srv, err := NewServer(Dependencies{
		CanonicalOrigin:        rp.Origin,
		AllowedOrigins:         []string{rp.Origin},
		DefaultAgentPort:       "8444",
		DetectedAgentAddresses: []string{"https://192.168.77.15:8444"},
		AgentBinaryHashes: func() map[string]string {
			return map[string]string{"windows/amd64": wantWinSHA}
		},
		SignDownloadQuery: func(target, tokenID string, exp time.Time) string {
			return "tid=" + tokenID + "&exp=1800000000&sig=" + strings.Repeat("cd", 32)
		},
		Store: store,
		Auth:  authSvc,
		CA:    ca,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	ownerKey := newAPITestKey(t, "b007-owner")
	regID, regCh, _ := authSvc.BeginPasskeyRegistration(ctx, "owner@ruru.nz", "127.0.0.1:4200")
	owner, _, err := authSvc.CreateOwner(ctx, regID, "owner@ruru.nz", "Owner", "", ownerKey.register(t, base64.RawURLEncoding.EncodeToString(regCh), rp))
	if err != nil {
		t.Fatalf("CreateOwner: %v", err)
	}
	lID, lCh, _ := authSvc.BeginPasskeyLogin(ctx, owner.Email, "127.0.0.1:4200")
	tok, sess, err := authSvc.CompletePasskeyLogin(ctx, lID, owner.Email, "", ownerKey.assert(t, base64.RawURLEncoding.EncodeToString(lCh), rp), "127.0.0.1:4200")
	if err != nil {
		t.Fatalf("CompletePasskeyLogin: %v", err)
	}
	csrf := auth.CSRFTokenForSession(sess)
	client, err := store.CreateClient(ctx, Client{Name: "Acme"})
	if err != nil {
		t.Fatalf("CreateClient: %v", err)
	}

	// Obtain action step-up for token create.
	target := canonicalTokenTarget(client.ID, "Office PCs", 5, 24, false, nil)
	suBeginBody, _ := json.Marshal(map[string]any{
		"action_type": StepUpActionTokenCreate,
		"payload":     target,
	})
	suBeginReq := httptest.NewRequest(http.MethodPost, "/api/v1/auth/stepup/begin", bytes.NewReader(suBeginBody))
	suBeginReq.AddCookie(auth.BuildSessionCookie(tok))
	suBeginReq.Header.Set(auth.CSRFHeaderName, csrf)
	suBeginReq.Header.Set("Origin", rp.Origin)
	suBeginReq.Header.Set("Sec-Fetch-Site", "same-origin")
	suBeginReq.Header.Set("X-Ruru-Request", "1")
	suBeginRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(suBeginRec, suBeginReq)
	if suBeginRec.Code != http.StatusOK {
		t.Fatalf("stepup begin status = %d (%s)", suBeginRec.Code, suBeginRec.Body.String())
	}
	var suResp struct {
		StepUpID  string `json:"stepup_id"`
		Challenge string `json:"challenge"`
	}
	_ = json.Unmarshal(suBeginRec.Body.Bytes(), &suResp)

	instBody, _ := json.Marshal(map[string]any{
		"label":            "Office PCs",
		"max_uses":         5,
		"ttl_hours":        24,
		"require_approval": false,
		"stepup": &auth.ActionStepUpProof{
			StepUpID:  suResp.StepUpID,
			Assertion: ownerKey.assert(t, suResp.Challenge, rp),
		},
	})
	instReq := httptest.NewRequest(http.MethodPost, "/api/v1/clients/"+client.ID+"/installer", bytes.NewReader(instBody))
	instReq.AddCookie(auth.BuildSessionCookie(tok))
	instReq.Header.Set(auth.CSRFHeaderName, csrf)
	instReq.Header.Set("Origin", rp.Origin)
	instReq.Header.Set("Sec-Fetch-Site", "same-origin")
	instReq.Header.Set("X-Ruru-Request", "1")
	instRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(instRec, instReq)
	if instRec.Code != http.StatusCreated {
		t.Fatalf("generate installer status = %d (%s)", instRec.Code, instRec.Body.String())
	}

	var resp struct {
		BundleFormat     int             `json:"bundle_format"`
		EnrollmentBundle json.RawMessage `json:"enrollment_bundle"`
	}
	if err := json.Unmarshal(instRec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode installer resp: %v", err)
	}
	if resp.BundleFormat != 2 {
		t.Fatalf("bundle_format = %d, want 2", resp.BundleFormat)
	}
	parsed, err := agentenroll.ParseBundle(resp.EnrollmentBundle, time.Now().UTC())
	if err != nil {
		t.Fatalf("agentenroll.ParseBundle failed on Server format 2 output: %v\nraw=%s", err, string(resp.EnrollmentBundle))
	}
	if parsed.CACertPEM == "" {
		t.Fatal("format 2 bundle missing ca_cert_pem")
	}
	if parsed.DownloadQuery["windows/amd64"] == "" {
		t.Fatal("format 2 bundle missing download_query[windows/amd64]")
	}
	if parsed.AgentSHA256["windows/amd64"] != wantWinSHA {
		t.Fatalf("agent_sha256[windows/amd64] = %q, want %q", parsed.AgentSHA256["windows/amd64"], wantWinSHA)
	}
}
