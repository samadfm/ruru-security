// SPDX-License-Identifier: AGPL-3.0-only
package api

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"

	"github.com/ruru-security/ruru/internal/approval"
	"github.com/ruru-security/ruru/internal/server/auth"
	serverenroll "github.com/ruru-security/ruru/internal/server/enroll"
	"github.com/ruru-security/ruru/internal/signedcmd"
)

// TestPgHomePortalDeviceActionsTenantIsolation runs the Home portal device
// action endpoints against the migrated PostgreSQL database
// (RURU_TEST_API_DSN). It proves that a signed-in Home customer can create
// windows_update.install and software.uninstall signed commands only for their
// own devices, that passkey step-up is required, and that a Home customer
// cannot touch another Home customer's device.
func TestPgHomePortalDeviceActionsTenantIsolation(t *testing.T) {
	pg := newPg(t)
	ctx := context.Background()
	now := time.Date(2026, 12, 17, 14, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }
	rp := approval.RelyingParty{ID: "localhost", Origin: "https://localhost:9443"}
	ip := netip.MustParseAddr("127.0.0.1")

	// Same rule as the production resolver: a Home session sees only its own tenant.
	origResolve := pg.Resolve
	pg.Resolve = func(ctx context.Context) ([]string, bool, error) {
		if _, tenantID, ok := auth.HomeCustomerPrincipalFromContext(ctx); ok {
			return []string{tenantID}, false, nil
		}
		if origResolve != nil {
			return origResolve(ctx)
		}
		return nil, false, ErrNoScope
	}

	authStore := auth.NewPgStore(pg.DB)
	authSvc, err := auth.NewService(auth.Config{RP: rp, Store: authStore, Now: clock})
	if err != nil {
		t.Fatal(err)
	}
	srv, err := NewServer(Dependencies{
		InstallMode:     InstallModeProvider,
		CanonicalOrigin: rp.Origin,
		AllowedOrigins:  []string{rp.Origin},
		Store:           pg,
		Auth:            authSvc,
		SetupGate:       setupGate(t, pg),
		Now:             clock,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Create two Home customers (tenants), each with a registered passkey.
	createHomeCustomer := func(t *testing.T, email, familyName string) (string, *apiTestKey, approval.Key) {
		t.Helper()
		tenantID, err := pg.CreateHomeCustomerWithPassword(asMSP(ctx), ip, email, familyName, "NZ", "", "", now.Add(time.Hour), approval.Key{}, nil, 0)
		if err != nil {
			t.Fatalf("CreateHomeCustomerWithPassword: %v", err)
		}
		key := newAPITestKey(t, "home-"+email)
		_, ch, err := authSvc.BeginHomeCustomerPasskeyRegistration(ctx, email, "127.0.0.1")
		if err != nil {
			t.Fatalf("BeginHomeCustomerPasskeyRegistration: %v", err)
		}
		reg := key.register(t, base64.RawURLEncoding.EncodeToString(ch), rp)
		pk, err := authSvc.VerifyHomeCustomerPasskeyRegistration(reg, tenantID, ch)
		if err != nil {
			t.Fatalf("VerifyHomeCustomerPasskeyRegistration: %v", err)
		}
		authRec, err := pg.GetHomeCustomerAuth(ctx, tenantID)
		if err != nil {
			t.Fatalf("GetHomeCustomerAuth: %v", err)
		}
		authRec.Passkeys = append(authRec.Passkeys, pk)
		if err := pg.UpdateHomeCustomerAuth(ctx, authRec); err != nil {
			t.Fatalf("UpdateHomeCustomerAuth: %v", err)
		}
		return tenantID, key, pk
	}

	tenantA, homeKeyA, _ := createHomeCustomer(t, "alice@home.test", "Alice")
	tenantB, _, _ := createHomeCustomer(t, "bob@home.test", "Bob")

	devA, _ := newUUIDv4()
	devB, _ := newUUIDv4()
	for _, d := range []struct {
		id, tenant, host string
	}{
		{devA, tenantA, "HOME-PC-A"},
		{devB, tenantB, "HOME-PC-B"},
	} {
		if err := pg.CreateDevice(asClient(ctx, d.tenant), serverenroll.NewDevice{
			TenantID:  d.tenant,
			DeviceID:  d.id,
			Status:    "active",
			Serial:    "home-serial-" + d.id[:8],
			NotBefore: now.Add(-time.Hour),
			NotAfter:  now.Add(time.Hour),
			Hostname:  d.host,
		}); err != nil {
			t.Fatalf("CreateDevice: %v", err)
		}
	}

	// Home customer A session.
	token, hash, err := auth.RandomTokenAndHash(32)
	if err != nil {
		t.Fatal(err)
	}
	sessID, err := newUUIDv4()
	if err != nil {
		t.Fatal(err)
	}
	csrf := make([]byte, 32)
	if _, err := rand.Read(csrf); err != nil {
		t.Fatal(err)
	}
	sessAuth := auth.HomeCustomerSession{
		ID:         sessID,
		TenantID:   tenantA,
		TokenHash:  hash,
		CSRFSecret: csrf,
		CreatedAt:  now,
		LastSeenAt: now,
		ExpiresAt:  now.Add(time.Hour),
	}
	homeCSRF := auth.CSRFTokenForHomeCustomerSession(&sessAuth)
	apiSess := HomeCustomerSession{
		ID:         sessAuth.ID,
		TenantID:   sessAuth.TenantID,
		TokenHash:  sessAuth.TokenHash,
		CSRFSecret: sessAuth.CSRFSecret,
		CreatedAt:  sessAuth.CreatedAt,
		LastSeenAt: sessAuth.LastSeenAt,
		ExpiresAt:  sessAuth.ExpiresAt,
	}
	if err := pg.CreateHomeCustomerSession(ctx, apiSess); err != nil {
		t.Fatalf("CreateHomeCustomerSession: %v", err)
	}

	h := srv.Handler()
	doHomeReq := func(method, path string, body any) *httptest.ResponseRecorder {
		t.Helper()
		var buf bytes.Buffer
		if body != nil {
			_ = json.NewEncoder(&buf).Encode(body)
		}
		req := httptest.NewRequest(method, path, &buf)
		req.AddCookie(&http.Cookie{Name: auth.HomeSessionCookieName, Value: token})
		req.Header.Set("Origin", rp.Origin)
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		req.Header.Set(auth.RequestHeaderName, auth.RequestHeaderValue)
		req.Header.Set(auth.CSRFHeaderName, homeCSRF)
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	mintHomeStepUp := func(actionType string, payload map[string]any) *auth.ActionStepUpProof {
		t.Helper()
		rec := doHomeReq(http.MethodPost, "/api/v1/home/portal/stepup/begin", map[string]any{
			"action_type": actionType,
			"payload":     payload,
		})
		if rec.Code != http.StatusOK {
			t.Fatalf("home stepup/begin: %d %s", rec.Code, rec.Body.String())
		}
		var out struct {
			StepUpID  string `json:"stepup_id"`
			Challenge string `json:"challenge"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		return &auth.ActionStepUpProof{StepUpID: out.StepUpID, Assertion: homeKeyA.assert(t, out.Challenge, rp)}
	}

	// No step-up proof is refused.
	recNoStepUp := doHomeReq(http.MethodPost, "/api/v1/home/portal/devices/"+devA+"/update-windows", map[string]any{
		"kb": "KB5048685",
	})
	if recNoStepUp.Code != http.StatusForbidden {
		t.Fatalf("missing step up = %d, want 403: %s", recNoStepUp.Code, recNoStepUp.Body.String())
	}
	var stepUpErr struct {
		Error string `json:"error"`
		Code  string `json:"code"`
	}
	if err := json.Unmarshal([]byte(extractBody(recNoStepUp)), &stepUpErr); err != nil || stepUpErr.Code != "step_up_required" {
		t.Fatalf("expected step_up_required error, got %+v", stepUpErr)
	}

	// Valid step-up installs a Windows update on the customer's own device.
	proof := mintHomeStepUp(StepUpActionHomeWindowsUpdateInstall, map[string]any{
		"tenant_id":    tenantA,
		"device_id":    devA,
		"kb":           "KB5048685",
		"target_count": 1,
		"target_ids":   []string{devA},
	})
	if rec := doHomeReq(http.MethodPost, "/api/v1/home/portal/devices/"+devA+"/update-windows", map[string]any{
		"kb":       "KB5048685",
		"title":    "Security update",
		"severity": "Critical",
		"stepup":   proof,
	}); rec.Code != http.StatusCreated {
		t.Fatalf("own device update windows = %d, want 201: %s", rec.Code, rec.Body.String())
	}

	// Cross-tenant device is refused: device B belongs to another Home customer.
	proofB := mintHomeStepUp(StepUpActionHomeWindowsUpdateInstall, map[string]any{
		"tenant_id":    tenantA,
		"device_id":    devB,
		"kb":           "KB5048685",
		"target_count": 1,
		"target_ids":   []string{devB},
	})
	if rec := doHomeReq(http.MethodPost, "/api/v1/home/portal/devices/"+devB+"/update-windows", map[string]any{
		"kb":       "KB5048685",
		"title":    "Security update",
		"severity": "Critical",
		"stepup":   proofB,
	}); rec.Code != http.StatusNotFound {
		t.Fatalf("cross tenant update windows = %d, want 404: %s", rec.Code, rec.Body.String())
	}

	// Remove an app on the customer's own device.
	removeProof := mintHomeStepUp(StepUpActionHomeSoftwareUninstall, map[string]any{
		"tenant_id":    tenantA,
		"device_id":    devA,
		"package_id":   "Microsoft.Notepad",
		"version":      "1.0",
		"target_count": 1,
		"target_ids":   []string{devA},
	})
	if rec := doHomeReq(http.MethodPost, "/api/v1/home/portal/devices/"+devA+"/remove-app", map[string]any{
		"package_id":       "Microsoft.Notepad",
		"version":          "1.0",
		"uninstall_string": "winget uninstall --id Microsoft.Notepad --version 1.0 --disable-interactivity",
		"stepup":           removeProof,
	}); rec.Code != http.StatusCreated {
		t.Fatalf("own device remove app = %d, want 201: %s", rec.Code, rec.Body.String())
	}

	// Cross-tenant remove app is refused.
	removeProofB := mintHomeStepUp(StepUpActionHomeSoftwareUninstall, map[string]any{
		"tenant_id":    tenantA,
		"device_id":    devB,
		"package_id":   "Microsoft.Notepad",
		"version":      "1.0",
		"target_count": 1,
		"target_ids":   []string{devB},
	})
	if rec := doHomeReq(http.MethodPost, "/api/v1/home/portal/devices/"+devB+"/remove-app", map[string]any{
		"package_id":       "Microsoft.Notepad",
		"version":          "1.0",
		"uninstall_string": "winget uninstall --id Microsoft.Notepad --version 1.0 --disable-interactivity",
		"stepup":           removeProofB,
	}); rec.Code != http.StatusNotFound {
		t.Fatalf("cross tenant remove app = %d, want 404: %s", rec.Code, rec.Body.String())
	}

	// The signed commands were created for the home customer's own tenant only.
	cmds, err := pg.ListSignedCommands(asMSP(ctx), tenantA, 50)
	if err != nil {
		t.Fatalf("ListSignedCommands: %v", err)
	}
	foundUpdate := false
	foundUninstall := false
	for _, c := range cmds {
		for _, target := range c.Targets {
			switch {
			case c.Action == signedcmd.ActionWindowsUpdateInstall && target == devA:
				foundUpdate = true
			case c.Action == signedcmd.ActionSoftwareUninstall && target == devA:
				foundUninstall = true
			}
		}
	}
	if !foundUpdate {
		t.Fatal("no windows_update.install signed command for the home customer's device")
	}
	if !foundUninstall {
		t.Fatal("no software.uninstall signed command for the home customer's device")
	}
	t.Logf("Home portal device actions: update=%v uninstall=%v tenantA=%s", foundUpdate, foundUninstall, tenantA)
}

// extractBody returns the response body as a string, tolerating a nil recorder.
func extractBody(rec *httptest.ResponseRecorder) string {
	if rec == nil || rec.Body == nil {
		return ""
	}
	return rec.Body.String()
}
