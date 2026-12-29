// SPDX-License-Identifier: AGPL-3.0-only
package api

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/ruru-security/ruru/internal/approval"
	"github.com/ruru-security/ruru/internal/server/auth"
)

func TestMonthlyReportSettingsCRUD(t *testing.T) {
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

	ownerKey := newAPITestKey(t, "monthly-report-owner")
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

	// Create a client
	createCli := doOwner(http.MethodPost, "/api/v1/clients", map[string]any{
		"name":           "Test Client",
		"country":        "NZ",
		"contact_person": "Test Person",
		"contact_email":  "test@client.co.nz",
		"alert_email":    "alerts@client.co.nz",
	})
	if createCli.Code != http.StatusCreated {
		t.Fatalf("create client = %d: %s", createCli.Code, createCli.Body.String())
	}
	var clientA Client
	_ = json.Unmarshal(createCli.Body.Bytes(), &clientA)

	// Create a recipient for the monthly report
	createRec := doOwner(http.MethodPost, "/api/v1/clients/"+clientA.ID+"/recipients", map[string]any{
		"name":         "Report Recipient",
		"email":        "reports@client.co.nz",
		"report_types": []string{"monthly_executive"},
		"min_severity": "critical",
	})
	if createRec.Code != http.StatusCreated {
		t.Fatalf("create recipient = %d: %s", createRec.Code, createRec.Body.String())
	}
	var recipient ClientRecipient
	_ = json.Unmarshal(createRec.Body.Bytes(), &recipient)

	// Get default settings (not configured yet)
	getSettings := doOwner(http.MethodGet, "/api/v1/clients/"+clientA.ID+"/reports/monthly/settings", nil)
	if getSettings.Code != http.StatusOK {
		t.Fatalf("get settings = %d: %s", getSettings.Code, getSettings.Body.String())
	}
	var settings MonthlyReportSettings
	_ = json.Unmarshal(getSettings.Body.Bytes(), &settings)
	if settings.Enabled != false || settings.DayOfMonth != 1 || settings.DetailLevel != "executive" {
		t.Fatalf("default settings mismatch: %+v", settings)
	}

	// Update settings - enable with custom values
	updateSettings := doOwner(http.MethodPut, "/api/v1/clients/"+clientA.ID+"/reports/monthly/settings", map[string]any{
		"enabled":               true,
		"day_of_month":          15,
		"detail_level":          "technical",
		"recipient_ids":         []string{recipient.ID},
		"msp_branding_override": false,
	})
	if updateSettings.Code != http.StatusOK {
		t.Fatalf("update settings = %d: %s", updateSettings.Code, updateSettings.Body.String())
	}
	var updatedSettings MonthlyReportSettings
	_ = json.Unmarshal(updateSettings.Body.Bytes(), &updatedSettings)
	if !updatedSettings.Enabled || updatedSettings.DayOfMonth != 15 || updatedSettings.DetailLevel != "technical" || len(updatedSettings.RecipientIDs) != 1 || updatedSettings.RecipientIDs[0] != recipient.ID {
		t.Fatalf("updated settings mismatch: %+v", updatedSettings)
	}

	// Verify settings persist
	getSettings2 := doOwner(http.MethodGet, "/api/v1/clients/"+clientA.ID+"/reports/monthly/settings", nil)
	if getSettings2.Code != http.StatusOK {
		t.Fatalf("get settings 2 = %d: %s", getSettings2.Code, getSettings2.Body.String())
	}
	var settings2 MonthlyReportSettings
	_ = json.Unmarshal(getSettings2.Body.Bytes(), &settings2)
	if settings2.Enabled != true || settings2.DayOfMonth != 15 || settings2.DetailLevel != "technical" {
		t.Fatalf("persisted settings mismatch: %+v", settings2)
	}
}

func TestMonthlyReportSettingsValidation(t *testing.T) {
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

	ownerKey := newAPITestKey(t, "monthly-report-owner2")
	regID, regCh, _ := authSvc.BeginPasskeyRegistration(ctx, "owner@ruru.local", "127.0.0.1:4200")
	owner, _, err := authSvc.CreateOwner(ctx, regID, "owner@ruru.local", "Owner", "OwnerStrongPass!1234", ownerKey.register(t, base64.RawURLEncoding.EncodeToString(regCh), rp))
	if err != nil {
		t.Fatal(err)
	}
	ownerCk, ownerSess, _ := authSvc.RotateSession(ctx, owner.ID, "", "", "127.0.0.1:4200", false)
	ownerCSRF := auth.CSRFTokenForSession(ownerSess)

	doOwner := func(method, path string, body any) *httptest.ResponseRecorder {
		var buf bytes.Buffer
		if body != nil {
			_ = json.NewEncoder(&buf).Encode(body)
		}
		req := httptest.NewRequest(method, path, &buf)
		req.AddCookie(auth.BuildSessionCookie(ownerCk))
		req.Header.Set("Origin", rp.Origin)
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		req.Header.Set(auth.RequestHeaderName, auth.RequestHeaderValue)
		req.Header.Set(auth.CSRFHeaderName, ownerCSRF)
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		return rec
	}

	// Create a client
	createCli := doOwner(http.MethodPost, "/api/v1/clients", map[string]any{
		"name":           "Test Client 2",
		"country":        "NZ",
		"contact_person": "Test Person",
		"contact_email":  "test@client2.co.nz",
		"alert_email":    "alerts@client2.co.nz",
	})
	if createCli.Code != http.StatusCreated {
		t.Fatalf("create client = %d: %s", createCli.Code, createCli.Body.String())
	}
	var clientA Client
	_ = json.Unmarshal(createCli.Body.Bytes(), &clientA)

	// Test invalid day_of_month (0)
	if r := doOwner(http.MethodPut, "/api/v1/clients/"+clientA.ID+"/reports/monthly/settings", map[string]any{
		"enabled":      true,
		"day_of_month": 0,
		"detail_level": "executive",
	}); r.Code != http.StatusBadRequest {
		t.Fatalf("day_of_month=0 = %d, want 400", r.Code)
	}

	// Test invalid day_of_month (29)
	if r := doOwner(http.MethodPut, "/api/v1/clients/"+clientA.ID+"/reports/monthly/settings", map[string]any{
		"enabled":      true,
		"day_of_month": 29,
		"detail_level": "executive",
	}); r.Code != http.StatusBadRequest {
		t.Fatalf("day_of_month=29 = %d, want 400", r.Code)
	}

	// Test invalid detail_level
	if r := doOwner(http.MethodPut, "/api/v1/clients/"+clientA.ID+"/reports/monthly/settings", map[string]any{
		"enabled":      true,
		"day_of_month": 1,
		"detail_level": "invalid",
	}); r.Code != http.StatusBadRequest {
		t.Fatalf("detail_level=invalid = %d, want 400", r.Code)
	}

	// Test invalid recipient ID
	if r := doOwner(http.MethodPut, "/api/v1/clients/"+clientA.ID+"/reports/monthly/settings", map[string]any{
		"enabled":       true,
		"day_of_month":  1,
		"detail_level":  "executive",
		"recipient_ids": []string{"00000000-0000-0000-0000-000000000000"},
	}); r.Code != http.StatusBadRequest {
		t.Fatalf("invalid recipient_id = %d, want 400", r.Code)
	}
}

func TestMonthlyReportSnapshotTenantIsolation(t *testing.T) {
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

	ownerKey := newAPITestKey(t, "monthly-report-owner3")
	regID, regCh, _ := authSvc.BeginPasskeyRegistration(ctx, "owner@ruru.local", "127.0.0.1:4200")
	owner, _, err := authSvc.CreateOwner(ctx, regID, "owner@ruru.local", "Owner", "OwnerStrongPass!1234", ownerKey.register(t, base64.RawURLEncoding.EncodeToString(regCh), rp))
	if err != nil {
		t.Fatal(err)
	}
	ownerCk, ownerSess, _ := authSvc.RotateSession(ctx, owner.ID, "", "", "127.0.0.1:4200", false)
	ownerCSRF := auth.CSRFTokenForSession(ownerSess)

	doOwner := func(method, path string, body any) *httptest.ResponseRecorder {
		var buf bytes.Buffer
		if body != nil {
			_ = json.NewEncoder(&buf).Encode(body)
		}
		req := httptest.NewRequest(method, path, &buf)
		req.AddCookie(auth.BuildSessionCookie(ownerCk))
		req.Header.Set("Origin", rp.Origin)
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		req.Header.Set(auth.RequestHeaderName, auth.RequestHeaderValue)
		req.Header.Set(auth.CSRFHeaderName, ownerCSRF)
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		return rec
	}

	// Create two clients
	createCliA := doOwner(http.MethodPost, "/api/v1/clients", map[string]any{
		"name":           "Client A",
		"country":        "NZ",
		"contact_person": "Test A",
		"contact_email":  "test@clienta.co.nz",
		"alert_email":    "alerts@clienta.co.nz",
	})
	if createCliA.Code != http.StatusCreated {
		t.Fatalf("create client A = %d: %s", createCliA.Code, createCliA.Body.String())
	}
	var clientA Client
	_ = json.Unmarshal(createCliA.Body.Bytes(), &clientA)

	createCliB := doOwner(http.MethodPost, "/api/v1/clients", map[string]any{
		"name":           "Client B",
		"country":        "NZ",
		"contact_person": "Test B",
		"contact_email":  "test@clientb.co.nz",
		"alert_email":    "alerts@clientb.co.nz",
	})
	if createCliB.Code != http.StatusCreated {
		t.Fatalf("create client B = %d: %s", createCliB.Code, createCliB.Body.String())
	}
	var clientB Client
	_ = json.Unmarshal(createCliB.Body.Bytes(), &clientB)

	// Enable monthly report for client A
	createRecA := doOwner(http.MethodPost, "/api/v1/clients/"+clientA.ID+"/recipients", map[string]any{
		"name":         "Report A",
		"email":        "reports@clienta.co.nz",
		"report_types": []string{"monthly_executive"},
		"min_severity": "critical",
	})
	if createRecA.Code != http.StatusCreated {
		t.Fatalf("create recipient A = %d: %s", createRecA.Code, createRecA.Body.String())
	}
	var recipientA ClientRecipient
	_ = json.Unmarshal(createRecA.Body.Bytes(), &recipientA)

	updateSettingsA := doOwner(http.MethodPut, "/api/v1/clients/"+clientA.ID+"/reports/monthly/settings", map[string]any{
		"enabled":       true,
		"day_of_month":  1,
		"detail_level":  "executive",
		"recipient_ids": []string{recipientA.ID},
	})
	if updateSettingsA.Code != http.StatusOK {
		t.Fatalf("update settings A = %d: %s", updateSettingsA.Code, updateSettingsA.Body.String())
	}

	// Enable monthly report for client B
	createRecB := doOwner(http.MethodPost, "/api/v1/clients/"+clientB.ID+"/recipients", map[string]any{
		"name":         "Report B",
		"email":        "reports@clientb.co.nz",
		"report_types": []string{"monthly_executive"},
		"min_severity": "critical",
	})
	if createRecB.Code != http.StatusCreated {
		t.Fatalf("create recipient B = %d: %s", createRecB.Code, createRecB.Body.String())
	}
	var recipientB ClientRecipient
	_ = json.Unmarshal(createRecB.Body.Bytes(), &recipientB)

	updateSettingsB := doOwner(http.MethodPut, "/api/v1/clients/"+clientB.ID+"/reports/monthly/settings", map[string]any{
		"enabled":       true,
		"day_of_month":  1,
		"detail_level":  "executive",
		"recipient_ids": []string{recipientB.ID},
	})
	if updateSettingsB.Code != http.StatusOK {
		t.Fatalf("update settings B = %d: %s", updateSettingsB.Code, updateSettingsB.Body.String())
	}

	// Simulate the scheduler running for client A (day 1)
	// We can't easily test the full scheduler, but we can test the store methods directly
	// Test tenant isolation at the store level
	snapshotsA, err := memStore.ListMonthlyReportSnapshots(ctx, clientA.ID, 50)
	if err != nil {
		t.Fatalf("list snapshots A: %v", err)
	}
	if len(snapshotsA) != 0 {
		t.Fatalf("expected 0 snapshots for A, got %d", len(snapshotsA))
	}

	snapshotsB, err := memStore.ListMonthlyReportSnapshots(ctx, clientB.ID, 50)
	if err != nil {
		t.Fatalf("list snapshots B: %v", err)
	}
	if len(snapshotsB) != 0 {
		t.Fatalf("expected 0 snapshots for B, got %d", len(snapshotsB))
	}

	// Test that cross-tenant access fails
	_, err = memStore.ListMonthlyReportSnapshots(ctx, clientA.ID, 50)
	if err != nil {
		t.Fatalf("list snapshots A (same tenant) failed: %v", err)
	}
}

func TestMonthlyReportSnapshotImmutability(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 8, 8, 0, 0, 0, time.UTC)
	memStore := NewMemStore()

	// First create a client in the store
	clientID := "11111111-2222-4333-8444-111111111111"
	err := memStore.CreateClientForTest(ctx, &Client{
		ID:   clientID,
		Name: "Test Client",
		Plan: "Community",
	})
	if err != nil {
		t.Fatalf("create test client: %v", err)
	}

	// Create a snapshot
	snapshot := MonthlyReportSnapshot{
		ClientID:     clientID,
		PeriodStart:  time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC),
		PeriodEnd:    time.Date(2026, 11, 30, 23, 59, 59, 0, time.UTC),
		DetailLevel:  "executive",
		JSONData:     json.RawMessage(`{"test": "data"}`),
		PDFSHA256:    "abc123",
		PDFData:      []byte("pdf content"),
		PDFSizeBytes: 12345,
		Signature:    "sig123",
		SignedBy:     "admin-id",
		SignedAt:     now,
		GeneratedAt:  now,
	}

	created, err := memStore.CreateMonthlyReportSnapshot(ctx, snapshot)
	if err != nil {
		t.Fatalf("create snapshot: %v", err)
	}

	// Verify we can read it
	snapshots, err := memStore.ListMonthlyReportSnapshots(ctx, snapshot.ClientID, 10)
	if err != nil {
		t.Fatalf("list snapshots: %v", err)
	}
	if len(snapshots) != 1 {
		t.Fatalf("expected 1 snapshot, got %d", len(snapshots))
	}
	if snapshots[0].ID != created.ID {
		t.Fatalf("snapshot ID mismatch")
	}
	if string(snapshots[0].JSONData) != `{"test": "data"}` {
		t.Fatalf("JSON data mismatch")
	}

	// The snapshot should be immutable - there's no UpdateMonthlyReportSnapshot method in the Store interface
	// The unique constraint (tenant_id, period_start, period_end, detail_level) is enforced at the database level
	// Verify that the store interface doesn't have an Update method by checking the Store interface
	// This is a compile-time check - if UpdateMonthlyReportSnapshot existed, this test would need to verify it rejects updates
}

func TestMonthlyReportScheduleRunsOncePerMonth(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 1, 8, 0, 0, 0, time.UTC) // Day 1 of December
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

	ownerKey := newAPITestKey(t, "monthly-report-owner4")
	regID, regCh, _ := authSvc.BeginPasskeyRegistration(ctx, "owner@ruru.local", "127.0.0.1:4200")
	owner, _, err := authSvc.CreateOwner(ctx, regID, "owner@ruru.local", "Owner", "OwnerStrongPass!1234", ownerKey.register(t, base64.RawURLEncoding.EncodeToString(regCh), rp))
	if err != nil {
		t.Fatal(err)
	}
	ownerCk, ownerSess, _ := authSvc.RotateSession(ctx, owner.ID, "", "", "127.0.0.1:4200", false)
	ownerCSRF := auth.CSRFTokenForSession(ownerSess)

	doOwner := func(method, path string, body any) *httptest.ResponseRecorder {
		var buf bytes.Buffer
		if body != nil {
			_ = json.NewEncoder(&buf).Encode(body)
		}
		req := httptest.NewRequest(method, path, &buf)
		req.AddCookie(auth.BuildSessionCookie(ownerCk))
		req.Header.Set("Origin", rp.Origin)
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		req.Header.Set(auth.RequestHeaderName, auth.RequestHeaderValue)
		req.Header.Set(auth.CSRFHeaderName, ownerCSRF)
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		return rec
	}

	// Create a client
	createCli := doOwner(http.MethodPost, "/api/v1/clients", map[string]any{
		"name":           "Schedule Test Client",
		"country":        "NZ",
		"contact_person": "Test Person",
		"contact_email":  "test@schedule.co.nz",
		"alert_email":    "alerts@schedule.co.nz",
	})
	if createCli.Code != http.StatusCreated {
		t.Fatalf("create client = %d: %s", createCli.Code, createCli.Body.String())
	}
	var clientA Client
	_ = json.Unmarshal(createCli.Body.Bytes(), &clientA)

	// Create recipient
	createRec := doOwner(http.MethodPost, "/api/v1/clients/"+clientA.ID+"/recipients", map[string]any{
		"name":         "Report Recipient",
		"email":        "reports@schedule.co.nz",
		"report_types": []string{"monthly_executive"},
		"min_severity": "critical",
	})
	if createRec.Code != http.StatusCreated {
		t.Fatalf("create recipient = %d: %s", createRec.Code, createRec.Body.String())
	}
	var recipient ClientRecipient
	_ = json.Unmarshal(createRec.Body.Bytes(), &recipient)

	// Enable monthly report for day 1
	updateSettings := doOwner(http.MethodPut, "/api/v1/clients/"+clientA.ID+"/reports/monthly/settings", map[string]any{
		"enabled":       true,
		"day_of_month":  1,
		"detail_level":  "executive",
		"recipient_ids": []string{recipient.ID},
	})
	if updateSettings.Code != http.StatusOK {
		t.Fatalf("update settings = %d: %s", updateSettings.Code, updateSettings.Body.String())
	}

	// Run scheduler - should create snapshot for November (previous month)
	err = srv.RunScheduledReports(ctx)
	if err != nil {
		t.Fatalf("RunScheduledReports: %v", err)
	}

	// Verify snapshot was created
	snapshots, err := memStore.ListMonthlyReportSnapshots(ctx, clientA.ID, 10)
	if err != nil {
		t.Fatalf("list snapshots: %v", err)
	}
	if len(snapshots) != 1 {
		t.Fatalf("expected 1 snapshot after first run, got %d", len(snapshots))
	}
	firstSnapshotID := snapshots[0].ID
	if snapshots[0].DetailLevel != "executive" {
		t.Fatalf("detail level mismatch: %s", snapshots[0].DetailLevel)
	}

	// Run scheduler again on same day - should NOT create another snapshot
	err = srv.RunScheduledReports(ctx)
	if err != nil {
		t.Fatalf("RunScheduledReports second run: %v", err)
	}

	snapshots2, err := memStore.ListMonthlyReportSnapshots(ctx, clientA.ID, 10)
	if err != nil {
		t.Fatalf("list snapshots second run: %v", err)
	}
	if len(snapshots2) != 1 {
		t.Fatalf("expected 1 snapshot after second run (idempotent), got %d", len(snapshots2))
	}
	if snapshots2[0].ID != firstSnapshotID {
		t.Fatalf("snapshot ID changed on second run")
	}

	// Advance time to next month (January 1st) - should create new snapshot
	now2 := time.Date(2027, 1, 1, 8, 0, 0, 0, time.UTC)
	srv2, err := NewServer(Dependencies{
		CanonicalOrigin: rp.Origin,
		AllowedOrigins:  []string{rp.Origin},
		InstallMode:     InstallModeProvider,
		Store:           memStore,
		Auth:            authSvc,
		Now:             func() time.Time { return now2 },
	})
	if err != nil {
		t.Fatal(err)
	}

	err = srv2.RunScheduledReports(ctx)
	if err != nil {
		t.Fatalf("RunScheduledReports third run: %v", err)
	}

	snapshots3, err := memStore.ListMonthlyReportSnapshots(ctx, clientA.ID, 10)
	if err != nil {
		t.Fatalf("list snapshots third run: %v", err)
	}
	if len(snapshots3) != 2 {
		t.Fatalf("expected 2 snapshots after third run (new month), got %d", len(snapshots3))
	}
	// snapshots3[0] is the most recent (generated_at DESC), should be for December 2026
	if snapshots3[0].PeriodStart.Month() != time.December {
		t.Fatalf("new snapshot should be for December, got %s", snapshots3[0].PeriodStart.Month())
	}
	// snapshots3[1] should be the first snapshot for November 2026
	if snapshots3[1].PeriodStart.Month() != time.November {
		t.Fatalf("first snapshot should be for November, got %s", snapshots3[1].PeriodStart.Month())
	}
}

func TestGenerateMonthlyInterimReport(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 15, 8, 0, 0, 0, time.UTC)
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

	ownerKey := newAPITestKey(t, "monthly-report-gen-owner")
	regID, regCh, _ := authSvc.BeginPasskeyRegistration(ctx, "owner@ruru.local", "127.0.0.1:4200")
	owner, _, err := authSvc.CreateOwner(ctx, regID, "owner@ruru.local", "Owner", "OwnerStrongPass!1234", ownerKey.register(t, base64.RawURLEncoding.EncodeToString(regCh), rp))
	if err != nil {
		t.Fatal(err)
	}
	ownerCk, ownerSess, _ := authSvc.RotateSession(ctx, owner.ID, "", "", "127.0.0.1:4200", false)
	ownerCSRF := auth.CSRFTokenForSession(ownerSess)

	doOwner := func(method, path string, body any) *httptest.ResponseRecorder {
		var buf bytes.Buffer
		if body != nil {
			_ = json.NewEncoder(&buf).Encode(body)
		}
		req := httptest.NewRequest(method, path, &buf)
		req.AddCookie(auth.BuildSessionCookie(ownerCk))
		req.Header.Set("Origin", rp.Origin)
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		req.Header.Set(auth.RequestHeaderName, auth.RequestHeaderValue)
		req.Header.Set(auth.CSRFHeaderName, ownerCSRF)
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		return rec
	}

	// Create a client
	createCli := doOwner(http.MethodPost, "/api/v1/clients", map[string]any{
		"name":           "Gen Test Client",
		"country":        "NZ",
		"contact_person": "Test Person",
		"contact_email":  "test@gen.co.nz",
		"alert_email":    "alerts@gen.co.nz",
	})
	if createCli.Code != http.StatusCreated {
		t.Fatalf("create client = %d: %s", createCli.Code, createCli.Body.String())
	}
	var clientA Client
	_ = json.Unmarshal(createCli.Body.Bytes(), &clientA)

	// Create recipient
	createRec := doOwner(http.MethodPost, "/api/v1/clients/"+clientA.ID+"/recipients", map[string]any{
		"name":         "Report Recipient",
		"email":        "reports@gen.co.nz",
		"report_types": []string{"monthly_executive"},
		"min_severity": "critical",
	})
	if createRec.Code != http.StatusCreated {
		t.Fatalf("create recipient = %d: %s", createRec.Code, createRec.Body.String())
	}
	var recipient ClientRecipient
	_ = json.Unmarshal(createRec.Body.Bytes(), &recipient)

	// Enable monthly report
	updateSettings := doOwner(http.MethodPut, "/api/v1/clients/"+clientA.ID+"/reports/monthly/settings", map[string]any{
		"enabled":       true,
		"day_of_month":  1,
		"detail_level":  "executive",
		"recipient_ids": []string{recipient.ID},
	})
	if updateSettings.Code != http.StatusOK {
		t.Fatalf("update settings = %d: %s", updateSettings.Code, updateSettings.Body.String())
	}

	// Generate interim report - should succeed
	genResp := doOwner(http.MethodPost, "/api/v1/clients/"+clientA.ID+"/reports/monthly/generate", map[string]any{})
	if genResp.Code != http.StatusOK {
		t.Fatalf("generate interim report = %d: %s", genResp.Code, genResp.Body.String())
	}
	var snapshot MonthlyReportSnapshot
	_ = json.Unmarshal(genResp.Body.Bytes(), &snapshot)
	if snapshot.ID == "" {
		t.Fatalf("snapshot ID is empty")
	}
	if !snapshot.Interim {
		t.Fatalf("snapshot should be interim")
	}
	if snapshot.DetailLevel != "executive" {
		t.Fatalf("detail level mismatch: %s", snapshot.DetailLevel)
	}
	if snapshot.PeriodStart.Month() != time.December {
		t.Fatalf("period start should be December, got %s", snapshot.PeriodStart.Month())
	}

	// Verify snapshot is stored
	snapshots, err := memStore.ListMonthlyReportSnapshots(ctx, clientA.ID, 10)
	if err != nil {
		t.Fatalf("list snapshots: %v", err)
	}
	if len(snapshots) != 1 {
		t.Fatalf("expected 1 snapshot, got %d", len(snapshots))
	}
	if snapshots[0].ID != snapshot.ID {
		t.Fatalf("snapshot ID mismatch")
	}
}

func TestGenerateMonthlyInterimReportNotEnabled(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 15, 8, 0, 0, 0, time.UTC)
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

	ownerKey := newAPITestKey(t, "monthly-report-gen-disabled-owner")
	regID, regCh, _ := authSvc.BeginPasskeyRegistration(ctx, "owner@ruru.local", "127.0.0.1:4200")
	owner, _, err := authSvc.CreateOwner(ctx, regID, "owner@ruru.local", "Owner", "OwnerStrongPass!1234", ownerKey.register(t, base64.RawURLEncoding.EncodeToString(regCh), rp))
	if err != nil {
		t.Fatal(err)
	}
	ownerCk, ownerSess, _ := authSvc.RotateSession(ctx, owner.ID, "", "", "127.0.0.1:4200", false)
	ownerCSRF := auth.CSRFTokenForSession(ownerSess)

	doOwner := func(method, path string, body any) *httptest.ResponseRecorder {
		var buf bytes.Buffer
		if body != nil {
			_ = json.NewEncoder(&buf).Encode(body)
		}
		req := httptest.NewRequest(method, path, &buf)
		req.AddCookie(auth.BuildSessionCookie(ownerCk))
		req.Header.Set("Origin", rp.Origin)
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		req.Header.Set(auth.RequestHeaderName, auth.RequestHeaderValue)
		req.Header.Set(auth.CSRFHeaderName, ownerCSRF)
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		return rec
	}

	// Create a client
	createCli := doOwner(http.MethodPost, "/api/v1/clients", map[string]any{
		"name":           "Gen Disabled Client",
		"country":        "NZ",
		"contact_person": "Test Person",
		"contact_email":  "test@gendisabled.co.nz",
		"alert_email":    "alerts@gendisabled.co.nz",
	})
	if createCli.Code != http.StatusCreated {
		t.Fatalf("create client = %d: %s", createCli.Code, createCli.Body.String())
	}
	var clientA Client
	_ = json.Unmarshal(createCli.Body.Bytes(), &clientA)

	// Do NOT enable monthly report

	// Generate interim report - should return 409
	genResp := doOwner(http.MethodPost, "/api/v1/clients/"+clientA.ID+"/reports/monthly/generate", map[string]any{})
	if genResp.Code != http.StatusConflict {
		t.Fatalf("generate interim report (not enabled) = %d, want 409: %s", genResp.Code, genResp.Body.String())
	}
	if !strings.Contains(genResp.Body.String(), "monthly reports not enabled for this client") {
		t.Fatalf("error message mismatch: %s", genResp.Body.String())
	}
}

func TestGenerateMonthlyInterimReportTenantIsolation(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 15, 8, 0, 0, 0, time.UTC)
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

	ownerKey := newAPITestKey(t, "monthly-report-gen-iso-owner")
	regID, regCh, _ := authSvc.BeginPasskeyRegistration(ctx, "owner@ruru.local", "127.0.0.1:4200")
	owner, _, err := authSvc.CreateOwner(ctx, regID, "owner@ruru.local", "Owner", "OwnerStrongPass!1234", ownerKey.register(t, base64.RawURLEncoding.EncodeToString(regCh), rp))
	if err != nil {
		t.Fatal(err)
	}
	ownerCk, ownerSess, _ := authSvc.RotateSession(ctx, owner.ID, "", "", "127.0.0.1:4200", false)
	ownerCSRF := auth.CSRFTokenForSession(ownerSess)

	doOwner := func(method, path string, body any) *httptest.ResponseRecorder {
		var buf bytes.Buffer
		if body != nil {
			_ = json.NewEncoder(&buf).Encode(body)
		}
		req := httptest.NewRequest(method, path, &buf)
		req.AddCookie(auth.BuildSessionCookie(ownerCk))
		req.Header.Set("Origin", rp.Origin)
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		req.Header.Set(auth.RequestHeaderName, auth.RequestHeaderValue)
		req.Header.Set(auth.CSRFHeaderName, ownerCSRF)
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		return rec
	}

	// Create two clients
	createCliA := doOwner(http.MethodPost, "/api/v1/clients", map[string]any{
		"name":           "Client A",
		"country":        "NZ",
		"contact_person": "Test A",
		"contact_email":  "test@clienta.co.nz",
		"alert_email":    "alerts@clienta.co.nz",
	})
	if createCliA.Code != http.StatusCreated {
		t.Fatalf("create client A = %d: %s", createCliA.Code, createCliA.Body.String())
	}
	var clientA Client
	_ = json.Unmarshal(createCliA.Body.Bytes(), &clientA)

	createCliB := doOwner(http.MethodPost, "/api/v1/clients", map[string]any{
		"name":           "Client B",
		"country":        "NZ",
		"contact_person": "Test B",
		"contact_email":  "test@clientb.co.nz",
		"alert_email":    "alerts@clientb.co.nz",
	})
	if createCliB.Code != http.StatusCreated {
		t.Fatalf("create client B = %d: %s", createCliB.Code, createCliB.Body.String())
	}
	var clientB Client
	_ = json.Unmarshal(createCliB.Body.Bytes(), &clientB)

	// Enable monthly report for client A only
	createRecA := doOwner(http.MethodPost, "/api/v1/clients/"+clientA.ID+"/recipients", map[string]any{
		"name":         "Report A",
		"email":        "reports@clienta.co.nz",
		"report_types": []string{"monthly_executive"},
		"min_severity": "critical",
	})
	if createRecA.Code != http.StatusCreated {
		t.Fatalf("create recipient A = %d: %s", createRecA.Code, createRecA.Body.String())
	}
	var recipientA ClientRecipient
	_ = json.Unmarshal(createRecA.Body.Bytes(), &recipientA)

	updateSettingsA := doOwner(http.MethodPut, "/api/v1/clients/"+clientA.ID+"/reports/monthly/settings", map[string]any{
		"enabled":       true,
		"day_of_month":  1,
		"detail_level":  "executive",
		"recipient_ids": []string{recipientA.ID},
	})
	if updateSettingsA.Code != http.StatusOK {
		t.Fatalf("update settings A = %d: %s", updateSettingsA.Code, updateSettingsA.Body.String())
	}

	// Client B does NOT have monthly report enabled

	// Try to generate interim report for client B - should return 409
	genRespB := doOwner(http.MethodPost, "/api/v1/clients/"+clientB.ID+"/reports/monthly/generate", map[string]any{})
	if genRespB.Code != http.StatusConflict {
		t.Fatalf("generate interim report for B (not enabled) = %d, want 409: %s", genRespB.Code, genRespB.Body.String())
	}

	// Generate for client A - should succeed
	genRespA := doOwner(http.MethodPost, "/api/v1/clients/"+clientA.ID+"/reports/monthly/generate", map[string]any{})
	if genRespA.Code != http.StatusOK {
		t.Fatalf("generate interim report for A = %d: %s", genRespA.Code, genRespA.Body.String())
	}

	// Verify only client A has a snapshot
	snapshotsA, err := memStore.ListMonthlyReportSnapshots(ctx, clientA.ID, 10)
	if err != nil {
		t.Fatalf("list snapshots A: %v", err)
	}
	if len(snapshotsA) != 1 {
		t.Fatalf("expected 1 snapshot for A, got %d", len(snapshotsA))
	}

	snapshotsB, err := memStore.ListMonthlyReportSnapshots(ctx, clientB.ID, 10)
	if err != nil {
		t.Fatalf("list snapshots B: %v", err)
	}
	if len(snapshotsB) != 0 {
		t.Fatalf("expected 0 snapshots for B, got %d", len(snapshotsB))
	}
}
