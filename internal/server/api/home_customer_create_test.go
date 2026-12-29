// SPDX-License-Identifier: AGPL-3.0-only
package api

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/ruru-security/ruru/internal/server/auth"
)

// newHomeCustomerCreateServer builds a test server backed by MemStore for the
// home customer create handler tests.
func newHomeCustomerCreateServer(t *testing.T) (*Server, *MemStore) {
	t.Helper()
	s, mem, _ := newTestServer(t)
	return s, mem
}

func mspAdminCtx() context.Context {
	return auth.WithPrincipal(context.Background(), &auth.Session{}, &auth.Admin{
		ID:    "msp-admin-1",
		Role:  auth.RoleMSPAdmin,
		Email: "msp-admin@ruru.local",
	})
}

func postCreateHomeCustomer(srv *Server, ctx context.Context, body any) *httptest.ResponseRecorder {
	var buf bytes.Buffer
	if body != nil {
		_ = json.NewEncoder(&buf).Encode(body)
	}
	req := httptest.NewRequest(http.MethodPost, "/api/v1/home/customers", &buf)
	req = req.WithContext(ctx)
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	srv.handleCreateHomeCustomer(rec, req)
	return rec
}

func TestCreateHomeCustomerHappyPath(t *testing.T) {
	t.Parallel()
	srv, mem := newHomeCustomerCreateServer(t)

	rec := postCreateHomeCustomer(srv, mspAdminCtx(), map[string]any{
		"name":           "Smith Family",
		"country":        "NZ",
		"contact_email":  "smith@family.co.nz",
		"licence_status": "trial",
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("create home customer = %d, want 201: %s", rec.Code, rec.Body.String())
	}

	var got HomeCustomer
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatalf("parse response: %v", err)
	}
	if got.ID == "" {
		t.Fatal("expected non-empty customer id")
	}
	if got.Name != "Smith Family" {
		t.Errorf("name = %q, want %q", got.Name, "Smith Family")
	}
	if got.Country != "NZ" {
		t.Errorf("country = %q, want %q", got.Country, "NZ")
	}
	if got.ContactEmail != "smith@family.co.nz" {
		t.Errorf("contact_email = %q, want %q", got.ContactEmail, "smith@family.co.nz")
	}
	if got.LicenceStatus != "trial" {
		t.Errorf("licence_status = %q, want %q", got.LicenceStatus, "trial")
	}
	if got.DeviceCount != 0 {
		t.Errorf("device_count = %d, want 0", got.DeviceCount)
	}

	// The created customer must be retrievable from the store.
	stored, err := mem.GetHomeCustomer(context.Background(), got.ID)
	if err != nil {
		t.Fatalf("GetHomeCustomer: %v", err)
	}
	if stored.ID != got.ID || stored.Name != "Smith Family" {
		t.Errorf("stored customer mismatch: %+v", stored)
	}
}

func TestCreateHomeCustomerDefaultsLicenceStatus(t *testing.T) {
	t.Parallel()
	srv, _ := newHomeCustomerCreateServer(t)

	rec := postCreateHomeCustomer(srv, mspAdminCtx(), map[string]any{
		"name":          "Default Family",
		"contact_email": "default@family.co.nz",
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("create home customer = %d, want 201: %s", rec.Code, rec.Body.String())
	}
	var got HomeCustomer
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatalf("parse response: %v", err)
	}
	if got.LicenceStatus != "trial" {
		t.Errorf("licence_status = %q, want %q (default)", got.LicenceStatus, "trial")
	}
}

func TestCreateHomeCustomerRequiresWriteRole(t *testing.T) {
	t.Parallel()
	srv, _ := newHomeCustomerCreateServer(t)
	body := map[string]any{"name": "Role Family", "contact_email": "role@family.co.nz"}

	// Roles that are not installation Owner/MSP Admin must be rejected.
	roles := []auth.Role{auth.RoleMSPReadOnly, auth.RoleClientAdmin, auth.RoleViewer, auth.RoleNone}
	for _, role := range roles {
		ctx := auth.WithPrincipal(context.Background(), &auth.Session{}, &auth.Admin{
			ID:   "actor-" + string(role),
			Role: role,
		})
		rec := postCreateHomeCustomer(srv, ctx, body)
		if rec.Code != http.StatusForbidden {
			t.Errorf("role %s create home customer = %d, want 403: %s", role, rec.Code, rec.Body.String())
		}
	}

	// No principal at all is unauthenticated.
	rec := postCreateHomeCustomer(srv, context.Background(), body)
	if rec.Code != http.StatusUnauthorized {
		t.Errorf("no principal create home customer = %d, want 401: %s", rec.Code, rec.Body.String())
	}

	// MSP Admin is allowed (contrast check proving the rejection is role driven).
	rec = postCreateHomeCustomer(srv, mspAdminCtx(), body)
	if rec.Code != http.StatusCreated {
		t.Errorf("MSP Admin create home customer = %d, want 201: %s", rec.Code, rec.Body.String())
	}
}

func TestCreateHomeCustomerRejectsInvalidInput(t *testing.T) {
	t.Parallel()
	srv, _ := newHomeCustomerCreateServer(t)

	invalidName := strings.Repeat("a", 129)

	cases := []struct {
		name string
		body any
		want int
	}{
		{"empty name", map[string]any{"name": ""}, http.StatusBadRequest},
		{"name too long", map[string]any{"name": invalidName}, http.StatusBadRequest},
		{"invalid email", map[string]any{"name": "Bad Email Family", "contact_email": "not-an-email"}, http.StatusBadRequest},
		{"invalid licence status", map[string]any{"name": "Bad Licence Family", "licence_status": "platinum"}, http.StatusBadRequest},
		{"country too long", map[string]any{"name": "Long Country Family", "country": strings.Repeat("x", 65)}, http.StatusBadRequest},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec := postCreateHomeCustomer(srv, mspAdminCtx(), tc.body)
			if rec.Code != tc.want {
				t.Errorf("%s = %d, want %d: %s", tc.name, rec.Code, tc.want, rec.Body.String())
			}
		})
	}
}

// TestCreateHomeCustomerRejectsDuplicateEmail verifies that creating a Home
// customer with an email already used by another Home customer returns 409.
// If the duplicate email check in handleCreateHomeCustomer is removed, the
// second create returns 201 and this test fails.
func TestCreateHomeCustomerRejectsDuplicateEmail(t *testing.T) {
	t.Parallel()
	srv, _ := newHomeCustomerCreateServer(t)

	email := "dup@family.co.nz"

	rec := postCreateHomeCustomer(srv, mspAdminCtx(), map[string]any{
		"name":          "Dup Family One",
		"contact_email": email,
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("first create home customer = %d, want 201: %s", rec.Code, rec.Body.String())
	}

	// Same email, different case, must be rejected as a duplicate.
	rec = postCreateHomeCustomer(srv, mspAdminCtx(), map[string]any{
		"name":          "Dup Family Two",
		"contact_email": strings.ToUpper(email),
	})
	if rec.Code != http.StatusConflict {
		t.Errorf("duplicate email create home customer = %d, want 409: %s", rec.Code, rec.Body.String())
	}
}

// Creating a Home customer must write a home_customer.created audit entry with
// the acting admin and the new customer id.
func TestCreateHomeCustomerWritesAuditEvent(t *testing.T) {
	t.Parallel()
	srv, mem := newHomeCustomerCreateServer(t)
	rec := postCreateHomeCustomer(srv, mspAdminCtx(), map[string]any{
		"name":          "Audit Family",
		"contact_email": "audit.family@example.com",
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("create = %d, want 201: %s", rec.Code, rec.Body.String())
	}
	var got HomeCustomer
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	audits, err := mem.ListAudit(context.Background(), AuditQuery{})
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range audits {
		if a.Action == "home_customer.created" && a.Target == got.ID {
			if a.Actor != "msp-admin-1" || a.Details["name"] != "Audit Family" {
				t.Fatalf("unexpected audit entry %+v", a)
			}
			return
		}
	}
	t.Fatal("no home_customer.created audit entry found")
}
