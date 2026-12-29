// SPDX-License-Identifier: AGPL-3.0-only
package api

import (
	"context"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/ruru-security/ruru/internal/approval"
	"github.com/ruru-security/ruru/internal/server/auth"
	serverenroll "github.com/ruru-security/ruru/internal/server/enroll"
)

var rePathParam = regexp.MustCompile(`\{[^}]+\}`)

// TestPgAllGetRoutesNo500 calls every GET route under /api/v1/ registered in
// router.go as an MSP admin against the real migrated PostgreSQL database
// (RURU_TEST_API_DSN) and fails with the route name if any returns HTTP 500+.
func TestPgAllGetRoutesNo500(t *testing.T) {
	pg := newPg(t)
	origResolve := pg.Resolve
	pg.Resolve = func(ctx context.Context) ([]string, bool, error) {
		if _, adm, ok := auth.PrincipalFromContext(ctx); ok && adm != nil && !adm.Disabled {
			if adm.Role == auth.RoleOwner || adm.Role == auth.RoleMSPAdmin || adm.Role == auth.RoleMSPReadOnly {
				return nil, true, nil
			}
			return adm.AccessibleTenantIDs(), false, nil
		}
		if origResolve != nil {
			return origResolve(ctx)
		}
		return nil, false, ErrNoScope
	}
	ctx := context.Background()
	now := time.Now().UTC()
	clock := func() time.Time { return now }
	rp := approval.RelyingParty{ID: "localhost", Origin: "https://localhost:9443"}

	authStore := auth.NewPgStore(pg.DB)
	authSvc, err := auth.NewService(auth.Config{
		RP:    rp,
		Store: authStore,
		Now:   clock,
	})
	if err != nil {
		t.Fatalf("auth.NewService: %v", err)
	}

	srv, err := NewServer(Dependencies{
		InstallMode:     InstallModeProvider,
		CanonicalOrigin: rp.Origin,
		AllowedOrigins:  []string{rp.Origin},
		Store:           pg,
		Auth:            authSvc,
		Now:             clock,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	// Create installation owner (MSP admin) and session.
	ownerKey := newAPITestKey(t, "get-smoke-owner")
	regID, regCh, err := authSvc.BeginPasskeyRegistration(ctx, "get-smoke-owner@ruru.local", "127.0.0.1:4200")
	if err != nil {
		t.Fatalf("BeginPasskeyRegistration: %v", err)
	}
	owner, _, err := authSvc.CreateOwner(ctx, regID, "get-smoke-owner@ruru.local", "Smoke Owner", "OwnerSmokePass!1234",
		ownerKey.register(t, base64.RawURLEncoding.EncodeToString(regCh), rp))
	if err != nil {
		t.Fatalf("CreateOwner: %v", err)
	}
	t.Cleanup(func() {
		_ = pg.DB.InInstallation(context.Background(), false, false, func(tx pgx.Tx) error {
			_, err := tx.Exec(context.Background(), `DELETE FROM admins WHERE id = $1::uuid`, owner.ID)
			return err
		})
	})
	sessTok, _, err := authSvc.RotateSession(ctx, owner.ID, "", "", "127.0.0.1:4200", false)
	if err != nil {
		t.Fatalf("RotateSession: %v", err)
	}

	// Create a test client and test device in PostgreSQL.
	c, err := pg.CreateClient(asMSP(ctx), Client{Name: "GET Smoke Client", DefaultModules: DefaultRecommendedModules()})
	if err != nil {
		t.Fatalf("CreateClient: %v", err)
	}
	devID, err := newUUIDv4()
	if err != nil {
		t.Fatal(err)
	}
	if err := pg.CreateDevice(asClient(ctx, c.ID), serverenroll.NewDevice{
		TenantID:  c.ID,
		DeviceID:  devID,
		Status:    "active",
		Serial:    "get-smoke-serial-0001",
		NotBefore: now.Add(-time.Hour),
		NotAfter:  now.Add(time.Hour),
		Hostname:  "get-smoke-pc",
	}); err != nil {
		t.Fatalf("CreateDevice: %v", err)
	}
	dummyID, _ := newUUIDv4()

	// Enable all feature flags so preview GET routes (including home_signup) are also exercised.
	for _, flag := range []FeatureFlagKey{
		FeatureFlagVault, FeatureFlagRansomwareRestore, FeatureFlagSoftwareInstall,
		FeatureFlagApplicationControl, FeatureFlagMacAgentEnrollment, FeatureFlagHomeSignup,
	} {
		if _, err := pg.SetFeatureFlag(asMSP(ctx), string(flag), true, owner.ID); err != nil {
			t.Fatalf("SetFeatureFlag(%s): %v", flag, err)
		}
	}

	h := srv.Handler()
	routes := srv.RegisteredRoutes()
	tested := 0
	oidcProvidersStatus := 0
	for _, rt := range routes {
		if rt.Method != http.MethodGet || !strings.HasPrefix(rt.Path, "/api/v1/") {
			continue
		}
		tested++
		actualPath := rePathParam.ReplaceAllStringFunc(rt.Path, func(tok string) string {
			switch tok {
			case "{clientID}", "{id}":
				return c.ID
			case "{deviceID}":
				return devID
			default:
				return dummyID
			}
		})

		req := httptest.NewRequest(http.MethodGet, actualPath, nil)
		req.AddCookie(auth.BuildSessionCookie(sessTok))
		req.Header.Set("Origin", rp.Origin)
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		req.Header.Set(auth.RequestHeaderName, auth.RequestHeaderValue)

		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rt.Path == "/api/v1/home/signup/oidc/providers" {
			oidcProvidersStatus = rec.Code
		}
		if rec.Code >= 500 {
			t.Errorf("GET %s (called %s) returned HTTP %d: %s", rt.Path, actualPath, rec.Code, strings.TrimSpace(rec.Body.String()))
		}
	}
	if tested == 0 {
		t.Fatal("no GET /api/v1/ routes tested")
	}
	if oidcProvidersStatus != http.StatusOK {
		t.Fatalf("GET /api/v1/home/signup/oidc/providers with home_signup ON returned %d, want 200", oidcProvidersStatus)
	}
	t.Logf("Tested %d GET /api/v1/ routes", tested)

	// Regression check for GetFleetCVESummary with multiple clientIDs + filters
	// (ensures SQL parameter numbering stays contiguous as args grows).
	c2, err := pg.CreateClient(asMSP(ctx), Client{Name: "GET Smoke Client 2", DefaultModules: DefaultRecommendedModules()})
	if err != nil {
		t.Fatalf("CreateClient 2: %v", err)
	}
	if _, err := pg.GetFleetCVESummary(asMSP(ctx), srv.InstallationUUID(), "Critical", true, []string{c.ID, c2.ID}); err != nil {
		t.Fatalf("GetFleetCVESummary(multi-client, filtered): %v", err)
	}
}
