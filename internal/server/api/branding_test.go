// SPDX-License-Identifier: AGPL-3.0-only
package api

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"image"
	"image/color"
	"image/png"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/ruru-security/ruru/internal/approval"
	"github.com/ruru-security/ruru/internal/server/auth"
)

func createTestPNG() []byte {
	img := image.NewRGBA(image.Rect(0, 0, 10, 10))
	for y := 0; y < 10; y++ {
		for x := 0; x < 10; x++ {
			img.Set(x, y, color.RGBA{255, 0, 0, 255})
		}
	}
	var buf bytes.Buffer
	png.Encode(&buf, img)
	return buf.Bytes()
}

func TestProcessBrandingLogoFromReader(t *testing.T) {
	pngData := createTestPNG()

	// Test valid PNG
	out, format, err := processBrandingLogoFromReader(bytes.NewReader(pngData))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if format != "png" {
		t.Fatalf("expected format png, got %s", format)
	}
	if len(out) > maxBrandingLogoBytes {
		t.Fatalf("output exceeds limit: %d > %d", len(out), maxBrandingLogoBytes)
	}

	// Test empty reader
	_, _, err = processBrandingLogoFromReader(bytes.NewReader([]byte{}))
	if err == nil {
		t.Fatal("expected error for empty upload")
	}

	// Test oversized input
	largeData := bytes.Repeat([]byte{0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A}, maxBrandingLogoBytes/8+1)
	_, _, err = processBrandingLogoFromReader(bytes.NewReader(largeData))
	if err == nil {
		t.Fatal("expected error for oversized upload")
	}

	// Test invalid format
	_, _, err = processBrandingLogoFromReader(bytes.NewReader([]byte("not an image")))
	if err == nil {
		t.Fatal("expected error for invalid format")
	}
}

func makeAdmin(id string, role auth.Role, tenantIDs []string) *auth.Admin {
	return &auth.Admin{ID: id, Role: role, TenantIDs: tenantIDs}
}

// newTestAuthService creates a minimal auth.Service for testing.
func newTestAuthService(t *testing.T) *auth.Service {
	t.Helper()
	rp := approval.RelyingParty{ID: "test.ruru.local", Origin: "https://test.ruru.local"}
	now := time.Date(2026, 12, 1, 21, 0, 0, 0, time.UTC)
	svc, err := auth.NewService(auth.Config{
		RP:  rp,
		Now: func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	return svc
}

func TestLogoETagCaching(t *testing.T) {
	ctx := context.Background()
	store := NewMemStore()
	authSvc := newTestAuthService(t)
	srv := &Server{
		deps: Dependencies{
			Store: store,
			Auth:  authSvc,
		},
	}
	client := &Client{ID: "self-tenant-0001", Name: "MSP", IsSelf: true}
	if err := store.CreateClientForTest(ctx, client); err != nil {
		t.Fatal(err)
	}

	pngData := createTestPNG()

	// Directly save logo to store to bypass step-up (testing ETag on GET)
	_, adm, _ := auth.PrincipalFromContext(auth.WithPrincipal(context.Background(), &auth.Session{}, makeAdmin("admin", auth.RoleMSPAdmin, []string{"self-tenant-0001"})))
	_, err := store.SaveMSPBranding(ctx, MSPBranding{
		Logo:   pngData,
		Name:   "",
		Colour: "",
	}, adm.ID)
	if err != nil {
		t.Fatalf("SaveMSPBranding: %v", err)
	}

	// Get logo and check ETag
	req := httptest.NewRequest(http.MethodGet, "/api/v1/branding/msp/logo", nil)
	req = req.WithContext(auth.WithPrincipal(req.Context(), &auth.Session{ID: "00000000-0000-0000-0000-000000000001"}, makeAdmin("admin", auth.RoleMSPAdmin, []string{"self-tenant-0001"})))

	rec := httptest.NewRecorder()
	srv.handleGetMSPLogo(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("get logo failed: %d", rec.Code)
	}

	etag := rec.Header().Get("ETag")
	if etag == "" {
		t.Fatal("ETag header missing")
	}

	// Verify ETag matches content hash
	b, _ := store.GetMSPBranding(ctx)
	expectedETag := fmt.Sprintf(`"%x"`, sha256.Sum256(b.Logo))
	if etag != expectedETag {
		t.Fatalf("ETag mismatch: got %s, expected %s", etag, expectedETag)
	}

	// Request with If-None-Match should return 304
	req = httptest.NewRequest(http.MethodGet, "/api/v1/branding/msp/logo", nil)
	req.Header.Set("If-None-Match", etag)
	req = req.WithContext(auth.WithPrincipal(req.Context(), &auth.Session{ID: "00000000-0000-0000-0000-000000000001"}, makeAdmin("admin", auth.RoleMSPAdmin, []string{"self-tenant-0001"})))

	rec = httptest.NewRecorder()
	srv.handleGetMSPLogo(rec, req)
	if rec.Code != http.StatusNotModified {
		t.Fatalf("expected 304 Not Modified, got %d", rec.Code)
	}

	// Different ETag should return 200
	req = httptest.NewRequest(http.MethodGet, "/api/v1/branding/msp/logo", nil)
	req.Header.Set("If-None-Match", `"different"`)
	req = req.WithContext(auth.WithPrincipal(req.Context(), &auth.Session{ID: "00000000-0000-0000-0000-000000000001"}, makeAdmin("admin", auth.RoleMSPAdmin, []string{"self-tenant-0001"})))

	rec = httptest.NewRecorder()
	srv.handleGetMSPLogo(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 OK with different ETag, got %d", rec.Code)
	}
}

func TestClientLogoETagCaching(t *testing.T) {
	ctx := context.Background()
	store := NewMemStore()
	authSvc := newTestAuthService(t)
	srv := &Server{
		deps: Dependencies{
			Store: store,
			Auth:  authSvc,
		},
	}
	client := &Client{ID: "client-0001", Name: "Client 1"}
	if err := store.CreateClientForTest(ctx, client); err != nil {
		t.Fatal(err)
	}

	pngData := createTestPNG()

	// Directly save logo to store to bypass step-up (testing ETag on GET)
	_, adm, _ := auth.PrincipalFromContext(auth.WithPrincipal(context.Background(), &auth.Session{}, makeAdmin("admin", auth.RoleClientAdmin, []string{"client-0001"})))
	_, err := store.SaveClientBranding(ctx, "client-0001", ClientBranding{
		Logo: pngData,
	}, adm.ID)
	if err != nil {
		t.Fatalf("SaveClientBranding: %v", err)
	}

	// Get logo and check ETag
	req := httptest.NewRequest(http.MethodGet, "/api/v1/clients/client-0001/branding/logo", nil)
	req.SetPathValue("clientID", "client-0001")
	req = req.WithContext(auth.WithPrincipal(req.Context(), &auth.Session{ID: "00000000-0000-0000-0000-000000000001"}, makeAdmin("admin", auth.RoleClientAdmin, []string{"client-0001"})))

	rec := httptest.NewRecorder()
	srv.handleGetClientLogo(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("get logo failed: %d", rec.Code)
	}

	etag := rec.Header().Get("ETag")
	if etag == "" {
		t.Fatal("ETag header missing")
	}

	// Verify ETag matches content hash
	b, _ := store.GetClientBranding(ctx, "client-0001")
	expectedETag := fmt.Sprintf(`"%x"`, sha256.Sum256(b.Logo))
	if etag != expectedETag {
		t.Fatalf("ETag mismatch: got %s, expected %s", etag, expectedETag)
	}

	// Request with If-None-Match should return 304
	req = httptest.NewRequest(http.MethodGet, "/api/v1/clients/client-0001/branding/logo", nil)
	req.SetPathValue("clientID", "client-0001")
	req.Header.Set("If-None-Match", etag)
	req = req.WithContext(auth.WithPrincipal(req.Context(), &auth.Session{ID: "00000000-0000-0000-0000-000000000001"}, makeAdmin("admin", auth.RoleClientAdmin, []string{"client-0001"})))

	rec = httptest.NewRecorder()
	srv.handleGetClientLogo(rec, req)
	if rec.Code != http.StatusNotModified {
		t.Fatalf("expected 304 Not Modified, got %d", rec.Code)
	}
}
