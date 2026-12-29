// SPDX-License-Identifier: AGPL-3.0-only
package api

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/ruru-security/ruru/internal/approval"
	"github.com/ruru-security/ruru/internal/server/auth"
	"github.com/ruru-security/ruru/server/migrations"
)

func TestClientRecipientsCRUDValidationAndInitialSeed(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 8, 8, 0, 0, 0, time.UTC)
	rp := approval.RelyingParty{ID: "localhost", Origin: "https://localhost:9443"}
	authStore := auth.NewMemStore()
	authSvc, err := auth.NewService(auth.Config{RP: rp, Store: authStore, Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	memStore := NewMemStore()
	srv, err := NewServer(Dependencies{
		CanonicalOrigin: rp.Origin,
		AllowedOrigins:  []string{rp.Origin},
		InstallMode:     InstallModeProvider,
		Store:           memStore,
		Auth:            authSvc,
		Now:             func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}

	ownerKey := newAPITestKey(t, "recipients-owner")
	regID, regCh, _ := authSvc.BeginPasskeyRegistration(ctx, "owner@ruru.local", "127.0.0.1:4200")
	owner, _, err := authSvc.CreateOwner(ctx, regID, "owner@ruru.local", "Owner", "OwnerStrongPass!1234", ownerKey.register(t, base64.RawURLEncoding.EncodeToString(regCh), rp))
	if err != nil {
		t.Fatal(err)
	}
	ownerCk, ownerSess, _ := authSvc.RotateSession(ctx, owner.ID, "", "", "127.0.0.1:4200", false)
	ownerCSRF := auth.CSRFTokenForSession(ownerSess)

	doReqAs := func(ck, csrf, method, path string, body any) *httptest.ResponseRecorder {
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
	doOwner := func(method, path string, body any) *httptest.ResponseRecorder {
		return doReqAs(ownerCk, ownerCSRF, method, path, body)
	}

	// Creating a Client with alert_email seeds the initial recipient automatically.
	createCli := doOwner(http.MethodPost, "/api/v1/clients", map[string]any{
		"name":           "Totara Logistics",
		"country":        "NZ",
		"contact_person": "Wiremu Heke",
		"contact_email":  "wiremu@totara.co.nz",
		"alert_email":    "soc@totara.co.nz",
	})
	if createCli.Code != http.StatusCreated {
		t.Fatalf("create client = %d: %s", createCli.Code, createCli.Body.String())
	}
	var clientA Client
	_ = json.Unmarshal(createCli.Body.Bytes(), &clientA)

	// Viewer scoped to clientA can read recipients (shown read-only on Overview and Profile)
	// and cannot mutate them.
	invTok, _, _ := authSvc.CreateInvite(ctx, owner.ID, "viewer@totara.co.nz", auth.RoleViewer, []string{clientA.ID})
	vKey := newAPITestKey(t, "recipients-viewer")
	vRegID, vRegCh, _, _, _ := authSvc.BeginInviteAcceptance(ctx, invTok, "127.0.0.1:4210")
	viewer, err := authSvc.AcceptInvite(ctx, vRegID, invTok, "Viewer", "ViewerStrongPass!1234", vKey.register(t, base64.RawURLEncoding.EncodeToString(vRegCh), rp))
	if err != nil {
		t.Fatal(err)
	}
	vCk, vSess, _ := authSvc.RotateSession(ctx, viewer.ID, "", "", "127.0.0.1:4210", false)
	vCSRF := auth.CSRFTokenForSession(vSess)

	listViewer := doReqAs(vCk, "", http.MethodGet, "/api/v1/clients/"+clientA.ID+"/recipients", nil)
	if listViewer.Code != http.StatusOK {
		t.Fatalf("viewer list recipients = %d: %s", listViewer.Code, listViewer.Body.String())
	}
	var initialList struct {
		Recipients []ClientRecipient `json:"recipients"`
	}
	_ = json.Unmarshal(listViewer.Body.Bytes(), &initialList)
	if len(initialList.Recipients) != 1 || initialList.Recipients[0].Email != "soc@totara.co.nz" || initialList.Recipients[0].MinSeverity != "high" {
		t.Fatalf("initial seeded recipient mismatch: %+v", initialList.Recipients)
	}
	if r := doReqAs(vCk, vCSRF, http.MethodPost, "/api/v1/clients/"+clientA.ID+"/recipients", map[string]any{
		"name":             "Unauthorised",
		"email":            "unauth@totara.co.nz",
		"alert_categories": []string{"all"},
	}); r.Code != http.StatusForbidden {
		t.Fatalf("viewer create recipient = %d, want 403", r.Code)
	}

	// Validation: reject invalid email, empty alerts+reports, unknown category, unknown severity, duplicate email.
	badCases := []map[string]any{
		{"name": "Bad Email", "email": "not-an-email", "alert_categories": []string{"all"}},
		{"name": "Nothing Selected", "email": "exec@totara.co.nz", "alert_categories": []string{}, "report_types": []string{}},
		{"name": "Bad Category", "email": "exec@totara.co.nz", "alert_categories": []string{"unknown_cat"}},
		{"name": "Bad Report", "email": "exec@totara.co.nz", "report_types": []string{"daily_spam"}},
		{"name": "Bad Severity", "email": "exec@totara.co.nz", "alert_categories": []string{"detections"}, "min_severity": "urgent"},
	}
	for i, bc := range badCases {
		if r := doOwner(http.MethodPost, "/api/v1/clients/"+clientA.ID+"/recipients", bc); r.Code != http.StatusBadRequest {
			t.Fatalf("bad case %d = %d (%s), want 400", i, r.Code, r.Body.String())
		}
	}
	if dup := doOwner(http.MethodPost, "/api/v1/clients/"+clientA.ID+"/recipients", map[string]any{
		"name":             "Duplicate SOC",
		"email":            "SOC@totara.co.nz",
		"alert_categories": []string{"all"},
	}); dup.Code != http.StatusConflict {
		t.Fatalf("duplicate email = %d, want 409", dup.Code)
	}

	// Add a report-only executive recipient, update severity/alerts, then delete.
	addRec := doOwner(http.MethodPost, "/api/v1/clients/"+clientA.ID+"/recipients", map[string]any{
		"name":         "Wiremu Heke",
		"email":        "wiremu@totara.co.nz",
		"report_types": []string{"monthly_executive", "health_audit"},
		"min_severity": "critical",
	})
	if addRec.Code != http.StatusCreated {
		t.Fatalf("create second recipient = %d: %s", addRec.Code, addRec.Body.String())
	}
	var added ClientRecipient
	_ = json.Unmarshal(addRec.Body.Bytes(), &added)
	if len(added.AlertCategories) != 0 || len(added.ReportTypes) != 2 || added.MinSeverity != "critical" {
		t.Fatalf("created recipient mismatch: %+v", added)
	}

	patchRec := doOwner(http.MethodPatch, "/api/v1/clients/"+clientA.ID+"/recipients/"+added.ID, map[string]any{
		"alert_categories": []string{"detections", "enrollment"},
		"min_severity":     "medium",
	})
	if patchRec.Code != http.StatusOK {
		t.Fatalf("update recipient = %d: %s", patchRec.Code, patchRec.Body.String())
	}
	var updated ClientRecipient
	_ = json.Unmarshal(patchRec.Body.Bytes(), &updated)
	if len(updated.AlertCategories) != 2 || len(updated.ReportTypes) != 2 || updated.MinSeverity != "medium" {
		t.Fatalf("updated recipient mismatch: %+v", updated)
	}

	delRec := doOwner(http.MethodDelete, "/api/v1/clients/"+clientA.ID+"/recipients/"+added.ID, nil)
	if delRec.Code != http.StatusOK {
		t.Fatalf("delete recipient = %d: %s", delRec.Code, delRec.Body.String())
	}
}

func TestPgStoreClientRecipientsUpgradeBackfillAndRLS(t *testing.T) {
	ownerDSN := strings.TrimSpace(os.Getenv("RURU_TEST_OWNER_DSN"))
	apiDSN := strings.TrimSpace(os.Getenv("RURU_TEST_API_DSN"))
	if ownerDSN == "" || apiDSN == "" {
		t.Skip("RURU_TEST_OWNER_DSN and RURU_TEST_API_DSN required")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	ownerConn, err := pgx.Connect(ctx, ownerDSN)
	if err != nil {
		t.Fatalf("connect owner: %v", err)
	}
	defer func() { _ = ownerConn.Close(context.Background()) }()

	// Verify upgrade migration path: apply 0001..0019, insert 2 Clients (one with alert_email,
	// one without), then apply 0020_client_recipients.sql as the non-superuser migration role
	// and verify alert_email becomes the first recipient under FORCE ROW LEVEL SECURITY.
	if _, err := ownerConn.Exec(ctx, `DROP SCHEMA public CASCADE; CREATE SCHEMA public; CREATE EXTENSION IF NOT EXISTS pgcrypto;`); err != nil {
		t.Fatalf("reset schema: %v", err)
	}
	entries, err := fs.ReadDir(migrations.FS, ".")
	if err != nil {
		t.Fatal(err)
	}
	var pre0020, from0020 []string
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".sql") {
			if strings.HasPrefix(e.Name(), "000") || strings.HasPrefix(e.Name(), "001") {
				pre0020 = append(pre0020, e.Name())
			} else {
				from0020 = append(from0020, e.Name())
			}
		}
	}
	sort.Strings(pre0020)
	sort.Strings(from0020)
	for _, name := range pre0020 {
		raw, rErr := fs.ReadFile(migrations.FS, name)
		if rErr != nil {
			t.Fatal(rErr)
		}
		if _, rErr = ownerConn.Exec(ctx, string(raw)); rErr != nil {
			t.Fatalf("apply %s: %v", name, rErr)
		}
	}

	tWithAlert := "11111111-2222-4333-8444-aaaaaaaaaaaa"
	tNoAlert := "11111111-2222-4333-8444-bbbbbbbbbbbb"
	if _, err := ownerConn.Exec(ctx, `SELECT set_config('ruru.tenant_ids', $1, false)`, tWithAlert+","+tNoAlert); err != nil {
		t.Fatal(err)
	}
	if _, err := ownerConn.Exec(ctx, `
		INSERT INTO tenants (id, name, country, contact_person, contact_email, alert_email)
		VALUES
			($1::uuid, 'Upgrade Client A', 'NZ', 'Aroha Kingi', 'aroha@clienta.co.nz', 'alerts@clienta.co.nz'),
			($2::uuid, 'Upgrade Client B', 'NZ', '', 'ops@clientb.co.nz', '')`,
		tWithAlert, tNoAlert,
	); err != nil {
		t.Fatalf("seed pre-0020 tenants: %v", err)
	}
	if _, err := ownerConn.Exec(ctx, `SELECT set_config('ruru.tenant_ids', '', false)`); err != nil {
		t.Fatal(err)
	}

	// Apply 0020 and any later migrations with empty ruru.tenant_ids (exact production upgrade state).
	for _, name := range from0020 {
		raw, rErr := fs.ReadFile(migrations.FS, name)
		if rErr != nil {
			t.Fatal(rErr)
		}
		if _, rErr = ownerConn.Exec(ctx, string(raw)); rErr != nil {
			t.Fatalf("apply %s: %v", name, rErr)
		}
	}

	// Verify via PgStore (ruru_app) that Upgrade Client A received its backfilled recipient,
	// Upgrade Client B has 0 recipients, and cross-tenant isolation holds.
	s := newPg(t)
	bg := context.Background()
	gotA, err := s.ListClientRecipients(asClient(bg, tWithAlert), tWithAlert)
	if err != nil {
		t.Fatalf("ListClientRecipients(A): %v", err)
	}
	if len(gotA) != 1 || gotA[0].Email != "alerts@clienta.co.nz" || gotA[0].Name != "Aroha Kingi" || gotA[0].MinSeverity != "high" {
		t.Fatalf("migrated recipient A = %+v, want alerts@clienta.co.nz", gotA)
	}

	gotB, err := s.ListClientRecipients(asClient(bg, tNoAlert), tNoAlert)
	if err != nil || len(gotB) != 0 {
		t.Fatalf("ListClientRecipients(B) = (%+v, %v), want 0", gotB, err)
	}

	// Tenant B cannot read, update, or delete Tenant A's recipient under FORCE RLS.
	if _, err := s.ListClientRecipients(asClient(bg, tNoAlert), tWithAlert); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Tenant B read Tenant A recipients = %v, want ErrNotFound", err)
	}
	if err := s.DeleteClientRecipient(asClient(bg, tNoAlert), tWithAlert, gotA[0].ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Tenant B delete Tenant A recipient = %v, want ErrNotFound", err)
	}
}
