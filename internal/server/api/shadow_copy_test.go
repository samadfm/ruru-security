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

func newShadowCopyTestServer(t *testing.T) (*Server, *MemStore, *auth.Service) {
	t.Helper()
	rp := approval.RelyingParty{ID: "localhost", Origin: "https://localhost:9443"}
	authStore := auth.NewMemStore()
	authSvc, err := auth.NewService(auth.Config{RP: rp, Store: authStore})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	mem := NewMemStore()
	s, err := NewServer(Dependencies{
		CanonicalOrigin: rp.Origin,
		AllowedOrigins:  []string{rp.Origin},
		Store:           mem,
		Auth:            authSvc,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	return s, mem, authSvc
}

func shadowCopyOwnerSession(t *testing.T, ctx context.Context, authSvc *auth.Service) (string, string, string) {
	t.Helper()
	rp := approval.RelyingParty{ID: "localhost", Origin: "https://localhost:9443"}
	ownerKey := newAPITestKey(t, "shadow-owner-key")
	regID, regCh, err := authSvc.BeginPasskeyRegistration(ctx, "owner@ruru.local", "127.0.0.1:4200")
	if err != nil {
		t.Fatalf("BeginPasskeyRegistration: %v", err)
	}
	owner, _, err := authSvc.CreateOwner(ctx, regID, "owner@ruru.local", "Owner", "OwnerStrongPass!1234", ownerKey.register(t, base64.RawURLEncoding.EncodeToString(regCh), rp))
	if err != nil {
		t.Fatalf("CreateOwner: %v", err)
	}
	cookieTok, ownerSess, err := authSvc.RotateSession(ctx, owner.ID, "", "", "127.0.0.1:4200", false)
	if err != nil {
		t.Fatalf("RotateSession: %v", err)
	}
	return cookieTok, auth.CSRFTokenForSession(ownerSess), owner.ID
}

func TestShadowCopyScheduleCronValidation(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	now := time.Date(2026, 12, 7, 14, 0, 0, 0, time.UTC)

	s, mem, authSvc := newShadowCopyTestServer(t)
	cookieTok, ownerCSRF, ownerID := shadowCopyOwnerSession(t, ctx, authSvc)

	rp := approval.RelyingParty{ID: "localhost", Origin: "https://localhost:9443"}

	if _, err := mem.SetFeatureFlag(ctx, "ransomware_restore", true, ownerID); err != nil {
		t.Fatalf("SetFeatureFlag: %v", err)
	}

	client, err := mem.CreateClient(ctx, Client{Name: "Acme Ltd", Country: "NZ", ContactEmail: "it@acme.co.nz"})
	if err != nil {
		t.Fatalf("CreateClient: %v", err)
	}
	devID, err := newUUIDv4()
	if err != nil {
		t.Fatalf("newUUIDv4: %v", err)
	}
	if err := mem.UpsertDevice(ctx, Device{
		ID:       devID,
		TenantID: client.ID,
		Hostname: "ACME-FILESRV01",
		OSName:   "Windows 11 Pro",
		Status:   "active",
		LastSeen: now,
	}); err != nil {
		t.Fatalf("UpsertDevice: %v", err)
	}

	createURL := "/api/v1/clients/" + client.ID + "/shadow-copy/schedules"

	doReq := func(method, path string, body any) *httptest.ResponseRecorder {
		t.Helper()
		var buf bytes.Buffer
		if body != nil {
			_ = json.NewEncoder(&buf).Encode(body)
		}
		req := httptest.NewRequest(method, path, &buf)
		req.AddCookie(auth.BuildSessionCookie(cookieTok))
		req.Header.Set("Origin", rp.Origin)
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		req.Header.Set(auth.RequestHeaderName, auth.RequestHeaderValue)
		req.Header.Set(auth.CSRFHeaderName, ownerCSRF)
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		s.Handler().ServeHTTP(rec, req)
		return rec
	}

	validCrons := []string{"0 2 * * *", "*/15 * * * *", "0 0 1,15 * *", "0-30 * * * *", "0 0 * * 1-5"}
	for _, cron := range validCrons {
		t.Run("create valid "+cron, func(t *testing.T) {
			rec := doReq(http.MethodPost, createURL, map[string]any{
				"device_id":       devID,
				"volume_path":     "C:\\",
				"schedule_cron":   cron,
				"max_storage_pct": 10,
			})
			if rec.Code != http.StatusCreated {
				t.Fatalf("create valid cron %q = %d, want 201: %s", cron, rec.Code, rec.Body.String())
			}
			var out ShadowCopyScheduleRecord
			if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
				t.Fatalf("unmarshal create: %v", err)
			}
			if out.ScheduleCron != cron {
				t.Fatalf("create stored cron %q, want %q", out.ScheduleCron, cron)
			}
		})
	}

	createInvalidCrons := []string{
		"",
		"notacron",
		"0 2 * *",
		"0 2 * * * *",
		"0 2 * * x",
		"0 2 * * !",
		"0 2 */2 * * /",
		strings.Repeat("9", 65),
	}
	for _, cron := range createInvalidCrons {
		t.Run("create invalid "+cron, func(t *testing.T) {
			rec := doReq(http.MethodPost, createURL, map[string]any{
				"device_id":       devID,
				"volume_path":     "C:\\",
				"schedule_cron":   cron,
				"max_storage_pct": 10,
			})
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("create invalid cron %q = %d, want 400: %s", cron, rec.Code, rec.Body.String())
			}
		})
	}

	// Seed a valid schedule to test updates against.
	seed := doReq(http.MethodPost, createURL, map[string]any{
		"device_id":       devID,
		"volume_path":     "C:\\",
		"schedule_cron":   "0 2 * * *",
		"max_storage_pct": 10,
	})
	if seed.Code != http.StatusCreated {
		t.Fatalf("seed create = %d, want 201: %s", seed.Code, seed.Body.String())
	}
	var seedOut ShadowCopySchedule
	if err := json.Unmarshal(seed.Body.Bytes(), &seedOut); err != nil {
		t.Fatalf("unmarshal seed: %v", err)
	}
	updateURL := "/api/v1/clients/" + client.ID + "/shadow-copy/schedules/" + seedOut.ID

	updateInvalidCrons := []string{
		"notacron",
		"0 2 * *",
		"0 2 * * * *",
		"0 2 * * x",
		"0 2 * * !",
		"0 2 */2 * * /",
		strings.Repeat("9", 65),
	}
	for _, cron := range updateInvalidCrons {
		t.Run("update invalid "+cron, func(t *testing.T) {
			rec := doReq(http.MethodPatch, updateURL, map[string]any{
				"schedule_cron": cron,
			})
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("update invalid cron %q = %d, want 400: %s", cron, rec.Code, rec.Body.String())
			}
		})
	}

	// A valid cron update must succeed; an empty cron update leaves the field untouched.
	for _, cron := range validCrons {
		t.Run("update valid "+cron, func(t *testing.T) {
			rec := doReq(http.MethodPatch, updateURL, map[string]any{
				"schedule_cron": cron,
			})
			if rec.Code != http.StatusOK {
				t.Fatalf("update valid cron %q = %d, want 200: %s", cron, rec.Code, rec.Body.String())
			}
		})
	}

	rec := doReq(http.MethodPatch, updateURL, map[string]any{
		"enabled": false,
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("update without cron = %d, want 200: %s", rec.Code, rec.Body.String())
	}
}
