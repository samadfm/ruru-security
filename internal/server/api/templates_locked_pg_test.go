// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/ruru-security/ruru/internal/approval"
	"github.com/ruru-security/ruru/internal/server/auth"
)

// validPolicySettings are settings that validate against DesiredPolicyV2 and
// are therefore accepted by validatePolicySettings. The built-in templates use
// an older firewall shape, so a custom template uses its own valid settings.
const validPolicySettings = `{
  "defender": {"managed": true, "real_time_protection": true},
  "firewall": {"managed": true, "domain": {"enabled": true}, "private": {"enabled": true}, "public": {"enabled": true}},
  "usb": {"managed": true, "mode": "read_only"}
}`

// TestPgBuiltinPolicyTemplatesAreLocked runs against the migrated PostgreSQL
// database (RURU_TEST_API_DSN). It proves that built-in policy templates can
// never be modified through the API: PUT/PATCH/DELETE on the template and on
// its app-control settings and allow list all return 403 or 409 (never 200 or
// 500), while a custom copy can be created, edited and deleted.
func TestPgBuiltinPolicyTemplatesAreLocked(t *testing.T) {
	pg := newPg(t)
	ctx := context.Background()
	now := time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }
	rp := approval.RelyingParty{ID: "localhost", Origin: "https://localhost:9443"}

	// The installation owner (MSP admin) reaches any client-scoped route.
	origResolve := pg.Resolve
	pg.Resolve = func(ctx context.Context) ([]string, bool, error) {
		if _, adm, ok := auth.PrincipalFromContext(ctx); ok && adm != nil &&
			(adm.Role == auth.RoleOwner || adm.Role == auth.RoleMSPAdmin) {
			return nil, true, nil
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

	ownerKey := newAPITestKey(t, "pg-templates-locked-owner")
	regID, regCh, err := authSvc.BeginPasskeyRegistration(ctx, "pg-templates-locked-owner@ruru.local", "127.0.0.1:4200")
	if err != nil {
		t.Fatal(err)
	}
	owner, _, err := authSvc.CreateOwner(ctx, regID, "pg-templates-locked-owner@ruru.local", "Owner", "OwnerStrongPass!1234",
		ownerKey.register(t, base64.RawURLEncoding.EncodeToString(regCh), rp))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = pg.DB.InInstallation(context.Background(), false, false, func(tx pgx.Tx) error {
			_, err := tx.Exec(context.Background(), `DELETE FROM admins WHERE id = $1::uuid`, owner.ID)
			return err
		})
	})
	sessTok, ownerSess, err := authSvc.RotateSession(ctx, owner.ID, "", "", "127.0.0.1:4200", false)
	if err != nil {
		t.Fatal(err)
	}
	ownerCSRF := auth.CSRFTokenForSession(ownerSess)

	client, err := pg.CreateClient(asMSP(ctx), Client{Name: "Templates Locked Client", DefaultModules: DefaultRecommendedModules()})
	if err != nil {
		t.Fatalf("CreateClient failed: %v", err)
	}
	if err := pg.SeedBuiltinTemplatesForTenant(ctx, client.ID); err != nil {
		t.Fatalf("SeedBuiltinTemplatesForTenant failed: %v", err)
	}
	// Enable application_control so the app-control routes are reachable and
	// the built-in lock can be exercised on them (otherwise they 404).
	if _, err := pg.SetFeatureFlag(asMSP(ctx), "application_control", true, owner.ID); err != nil {
		t.Fatalf("SetFeatureFlag application_control: %v", err)
	}

	doReq := func(ck, csrf string, method, path string, body any) *httptest.ResponseRecorder {
		t.Helper()
		var buf bytes.Buffer
		if body != nil {
			_ = json.NewEncoder(&buf).Encode(body)
		}
		req := httptest.NewRequest(method, path, &buf)
		req.AddCookie(auth.BuildSessionCookie(ck))
		req.Header.Set("Origin", rp.Origin)
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		req.Header.Set(auth.RequestHeaderName, auth.RequestHeaderValue)
		if csrf != "" {
			req.Header.Set(auth.CSRFHeaderName, csrf)
		}
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		return rec
	}

	// List templates and pick a built-in one.
	rec := doReq(sessTok, ownerCSRF, http.MethodGet, "/api/v1/policy-templates", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("list templates: expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	var listResp struct {
		Templates []PolicyTemplate `json:"templates"`
	}
	if err := json.NewDecoder(rec.Body).Decode(&listResp); err != nil {
		t.Fatalf("decode list: %v", err)
	}
	var builtinID string
	for _, tpl := range listResp.Templates {
		if tpl.IsBuiltin {
			builtinID = tpl.ID
			break
		}
	}
	if builtinID == "" {
		t.Fatal("no built-in template found after seeding")
	}

	tmplPath := "/api/v1/policy-templates/" + builtinID
	appCtrlPath := tmplPath + "/app-control"
	allowListPath := appCtrlPath + "/allow-list"
	allowEntryPath := allowListPath + "/00000000-0000-0000-0000-000000000000"

	patchBody := map[string]any{
		"name":        "Renamed",
		"description": "Renamed",
		"settings":    json.RawMessage(validPolicySettings),
	}
	delBody := map[string]any{"stepup": map[string]any{}}
	appCtrlBody := map[string]any{"mode": "off", "change_summary": "lock test"}
	allowEntry := map[string]any{
		"type":          "path",
		"value":         `C:\Windows\System32\notepad.exe`,
		"friendly_name": "Notepad",
	}

	// Every mutating call on a built-in template is refused: never 200, never 500.
	mutations := []struct {
		method, path string
		body         any
		want         int
	}{
		{http.MethodPut, tmplPath, nil, http.StatusMethodNotAllowed},
		{http.MethodPatch, tmplPath + "?change_summary=lock%20test", patchBody, http.StatusForbidden},
		{http.MethodDelete, tmplPath, delBody, http.StatusForbidden},
		{http.MethodPatch, appCtrlPath + "?change_summary=lock%20test", appCtrlBody, http.StatusForbidden},
		{http.MethodPost, allowListPath, allowEntry, http.StatusForbidden},
		{http.MethodDelete, allowEntryPath, nil, http.StatusForbidden},
	}
	for _, m := range mutations {
		rec := doReq(sessTok, ownerCSRF, m.method, m.path, m.body)
		if rec.Code == http.StatusOK || rec.Code == http.StatusInternalServerError {
			t.Fatalf("%s %s: built-in template must not be modifiable, got %d: %s", m.method, m.path, rec.Code, rec.Body.String())
		}
		if rec.Code != m.want {
			t.Errorf("%s %s: expected %d, got %d: %s", m.method, m.path, m.want, rec.Code, rec.Body.String())
		}
	}

	// The built-in template itself is unchanged.
	unchanged, err := pg.GetPolicyTemplate(asClient(ctx, client.ID), builtinID)
	if err != nil {
		t.Fatalf("GetPolicyTemplate builtin: %v", err)
	}
	if unchanged.Name == "Renamed" {
		t.Fatal("built-in template name was changed despite refusal")
	}

	// A custom copy can be created, edited and deleted.
	customID, err := newUUIDv4()
	if err != nil {
		t.Fatal(err)
	}
	created, err := pg.CreatePolicyTemplate(asClient(ctx, client.ID), PolicyTemplate{
		ID:          customID,
		TenantID:    client.ID,
		Name:        "Custom workstation",
		Description: "Custom copy of a built-in template.",
		IsBuiltin:   false,
		CreatedBy:   owner.ID,
	}, json.RawMessage(validPolicySettings), owner.ID)
	if err != nil {
		t.Fatalf("create custom template: %v", err)
	}
	if created.ID != customID || created.IsBuiltin {
		t.Fatal("custom template was not created as custom")
	}

	// Edit the custom copy via the API.
	rec = doReq(sessTok, ownerCSRF, http.MethodPatch, "/api/v1/policy-templates/"+customID+"?change_summary=rename", patchBody)
	if rec.Code != http.StatusOK {
		t.Fatalf("update custom template: expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	var updated PolicyTemplate
	if err := json.NewDecoder(rec.Body).Decode(&updated); err != nil {
		t.Fatalf("decode updated: %v", err)
	}
	if updated.Name != "Renamed" {
		t.Errorf("custom template name = %q, want Renamed", updated.Name)
	}

	// Delete the custom copy via the API.
	rec = doReq(sessTok, ownerCSRF, http.MethodDelete, "/api/v1/policy-templates/"+customID, delBody)
	if rec.Code != http.StatusOK {
		t.Fatalf("delete custom template: expected 200, got %d: %s", rec.Code, rec.Body.String())
	}

	// Deleted custom template is gone.
	rec = doReq(sessTok, ownerCSRF, http.MethodGet, "/api/v1/policy-templates/"+customID, nil)
	if rec.Code != http.StatusNotFound {
		t.Errorf("get deleted custom template: expected 404, got %d: %s", rec.Code, rec.Body.String())
	}
}
