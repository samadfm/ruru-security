// SPDX-License-Identifier: AGPL-3.0-only
package api

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/ruru-security/ruru/internal/approval"
	"github.com/ruru-security/ruru/internal/server/auth"
)

func TestClientFieldsCreateUpdateValidationAndPartialPatch(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 8, 5, 30, 0, 0, time.UTC)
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

	ownerKey := newAPITestKey(t, "b056-client-owner")
	regID, regCh, err := authSvc.BeginPasskeyRegistration(ctx, "owner@ruru.local", "127.0.0.1:4200")
	if err != nil {
		t.Fatal(err)
	}
	owner, _, err := authSvc.CreateOwner(ctx, regID, "owner@ruru.local", "Owner", "OwnerStrongPass!1234", ownerKey.register(t, base64.RawURLEncoding.EncodeToString(regCh), rp))
	if err != nil {
		t.Fatal(err)
	}
	cookie, sess, err := authSvc.RotateSession(ctx, owner.ID, "", "", "127.0.0.1:4200", false)
	if err != nil {
		t.Fatal(err)
	}
	csrf := auth.CSRFTokenForSession(sess)

	doReq := func(method, path string, body any) *httptest.ResponseRecorder {
		t.Helper()
		var buf bytes.Buffer
		if body != nil {
			_ = json.NewEncoder(&buf).Encode(body)
		}
		req := httptest.NewRequest(method, path, &buf)
		req.AddCookie(auth.BuildSessionCookie(cookie))
		req.Header.Set("Origin", rp.Origin)
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		req.Header.Set(auth.RequestHeaderName, auth.RequestHeaderValue)
		req.Header.Set(auth.CSRFHeaderName, csrf)
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		return rec
	}

	// Strict validation rejects bad inputs with 400.
	badPayloads := []struct {
		label string
		body  map[string]any
	}{
		{"empty name", map[string]any{"name": "   "}},
		{"overlong name", map[string]any{"name": strings.Repeat("A", 129)}},
		{"control char in name", map[string]any{"name": "Acme\u0007Ltd"}},
		{"overlong legal_name", map[string]any{"name": "Acme", "legal_name": strings.Repeat("L", 161)}},
		{"bad nzbn length", map[string]any{"name": "Acme", "nzbn": "12345"}},
		{"bad nzbn alpha", map[string]any{"name": "Acme", "nzbn": "942900000000A"}},
		{"javascript website", map[string]any{"name": "Acme", "website": "javascript:alert(1)"}},
		{"userinfo website", map[string]any{"name": "Acme", "website": "https://user:pass@acme.co.nz"}},
		{"overlong address", map[string]any{"name": "Acme", "address": strings.Repeat("X", 301)}},
		{"bad phone", map[string]any{"name": "Acme", "phone": "+64 9 123 <script>"}},
		{"bad timezone", map[string]any{"name": "Acme", "timezone": "Mars/Olympus_Mons"}},
		{"bad primary email", map[string]any{"name": "Acme", "contact_email": "not-an-email"}},
		{"display-name angle email", map[string]any{"name": "Acme", "contact_email": "Aroha <aroha@acme.co.nz>"}},
		{"bad technical email", map[string]any{"name": "Acme", "contacts": map[string]any{"technical": map[string]any{"email": "bad@@acme.co.nz"}}}},
		{"bad billing email", map[string]any{"name": "Acme", "contacts": map[string]any{"billing": map[string]any{"email": "billing@localhost"}}}},
		{"bad alert_email", map[string]any{"name": "Acme", "alert_email": "not-an-email"}},
		{"negative device_limit", map[string]any{"name": "Acme", "device_limit": -1}},
		{"excessive device_limit", map[string]any{"name": "Acme", "device_limit": 100001}},
		{"bad start_date", map[string]any{"name": "Acme", "start_date": "08/12/2026"}},
		{"overlong tag", map[string]any{"name": "Acme", "tags": []string{strings.Repeat("t", 41)}}},
	}
	for _, tc := range badPayloads {
		if r := doReq(http.MethodPost, "/api/v1/clients", tc.body); r.Code != http.StatusBadRequest {
			t.Fatalf("%s: got status %d (%s), want 400", tc.label, r.Code, r.Body.String())
		}
	}

	// Create Client with full B-056 profile, contacts (primary, technical, billing), and service fields.
	createRec := doReq(http.MethodPost, "/api/v1/clients", map[string]any{
		"name":       "Kauri Accounting",
		"legal_name": "Kauri Accounting Limited",
		"country":    "New Zealand",
		"nzbn":       "9429 00000 1234",
		"industry":   "Accounting and Advisory",
		"website":    "https://kauri.co.nz",
		"address":    "Level 4, 120 Queen Street\nAuckland 1010",
		"phone":      "+64 9 555 0100",
		"timezone":   "Pacific/Auckland",
		"contacts": map[string]any{
			"primary": map[string]any{
				"name":  "Aroha Williams",
				"role":  "Managing Partner",
				"email": "aroha@kauri.co.nz",
				"phone": "+64 21 555 0101",
			},
			"technical": map[string]any{
				"name":  "Nikau Smith",
				"role":  "IT Lead",
				"email": "nikau@kauri.co.nz",
				"phone": "+64 21 555 0102",
			},
			"billing": map[string]any{
				"name":  "Moana Reid",
				"role":  "Finance Manager",
				"email": "accounts@kauri.co.nz",
				"phone": "+64 9 555 0109",
			},
		},
		"support_email": "helpdesk@msp.co.nz",
		"alert_email":   "noc-alerts@msp.co.nz",
		"plan":          "Managed Pro",
		"device_limit":  50,
		"start_date":    "2026-12-01",
		"tags":          []string{"Auckland", "Finance", "auckland"},
	})
	if createRec.Code != http.StatusCreated {
		t.Fatalf("create client = %d: %s", createRec.Code, createRec.Body.String())
	}
	var created Client
	if err := json.Unmarshal(createRec.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	if created.LegalName != "Kauri Accounting Limited" ||
		created.NZBN != "9429000001234" ||
		created.Industry != "Accounting and Advisory" ||
		created.Website != "https://kauri.co.nz" ||
		created.Phone != "+64 9 555 0100" ||
		created.Timezone != "Pacific/Auckland" ||
		created.Contacts.Primary.Name != "Aroha Williams" ||
		created.Contacts.Primary.Role != "Managing Partner" ||
		created.ContactPerson != "Aroha Williams" ||
		created.ContactEmail != "aroha@kauri.co.nz" ||
		created.Contacts.Technical.Email != "nikau@kauri.co.nz" ||
		created.Contacts.Billing.Email != "accounts@kauri.co.nz" ||
		created.DeviceLimit != 50 ||
		created.StartDate != "2026-12-01" ||
		len(created.Tags) != 2 {
		t.Fatalf("created client mismatch: %+v", created)
	}

	// Partial PATCH of default_modules preserves all B-056 profile, contact, and service fields.
	modRec := doReq(http.MethodPatch, "/api/v1/clients/"+created.ID, map[string]any{
		"default_modules": map[string]bool{"posture": true, "antivirus": true, "patching": false},
	})
	if modRec.Code != http.StatusOK {
		t.Fatalf("patch default_modules = %d: %s", modRec.Code, modRec.Body.String())
	}
	var afterMods Client
	_ = json.Unmarshal(modRec.Body.Bytes(), &afterMods)
	if afterMods.LegalName != "Kauri Accounting Limited" ||
		afterMods.Contacts.Technical.Email != "nikau@kauri.co.nz" ||
		afterMods.Contacts.Billing.Email != "accounts@kauri.co.nz" ||
		afterMods.DeviceLimit != 50 ||
		len(afterMods.Tags) != 2 {
		t.Fatalf("default_modules PATCH clobbered B-056 profile fields: %+v", afterMods)
	}

	// Partial PATCH updating technical contact + service limit preserves primary/billing contacts and modules.
	updRec := doReq(http.MethodPatch, "/api/v1/clients/"+created.ID, map[string]any{
		"name":         "Kauri Advisory",
		"device_limit": 75,
		"contacts": map[string]any{
			"technical": map[string]any{
				"email": "devops@kauri.co.nz",
			},
		},
		"tags": []string{"VIP", "ISO27001"},
	})
	if updRec.Code != http.StatusOK {
		t.Fatalf("patch client fields = %d: %s", updRec.Code, updRec.Body.String())
	}
	var afterUpd Client
	_ = json.Unmarshal(updRec.Body.Bytes(), &afterUpd)
	if afterUpd.Name != "Kauri Advisory" ||
		afterUpd.DeviceLimit != 75 ||
		afterUpd.Contacts.Technical.Name != "Nikau Smith" ||
		afterUpd.Contacts.Technical.Email != "devops@kauri.co.nz" ||
		afterUpd.Contacts.Billing.Email != "accounts@kauri.co.nz" ||
		afterUpd.Contacts.Primary.Email != "aroha@kauri.co.nz" ||
		afterUpd.DefaultModules["patching"] ||
		len(afterUpd.Tags) != 2 {
		t.Fatalf("unexpected client after PATCH: %+v", afterUpd)
	}
}

func TestPgStoreClientFieldsRoundTripAndRLS(t *testing.T) {
	s := newPg(t)
	bg := context.Background()
	msp := asMSP(bg)

	a, err := s.CreateClient(msp, Client{
		Name:      "Pohutukawa Legal",
		LegalName: "Pohutukawa Legal LLP",
		Country:   "New Zealand",
		NZBN:      "9429000009999",
		Industry:  "Legal Services",
		Website:   "https://pohutukawa.co.nz",
		Address:   "10 Customhouse Quay\nWellington",
		Phone:     "+64 4 555 0200",
		Timezone:  "Pacific/Auckland",
		Contacts: ClientContacts{
			Primary:   ClientContact{Name: "Mereana Tama", Role: "Partner", Email: "mereana@pohutukawa.co.nz", Phone: "+64 21 000 111"},
			Technical: ClientContact{Name: "Rangi Wiremu", Role: "Sysadmin", Email: "it@pohutukawa.co.nz", Phone: "+64 21 000 222"},
			Billing:   ClientContact{Name: "Hanaata King", Role: "Accounts", Email: "ap@pohutukawa.co.nz", Phone: "+64 4 555 0209"},
		},
		SupportEmail:   "support@msp.co.nz",
		AlertEmail:     "alerts@msp.co.nz",
		Plan:           "enterprise",
		DeviceLimit:    120,
		StartDate:      "2026-11-15",
		Tags:           []string{"Wellington", "Legal"},
		DefaultModules: DefaultRecommendedModules(),
	})
	if err != nil {
		t.Fatalf("CreateClient: %v", err)
	}
	if a.Country != "NZ" ||
		a.LegalName != "Pohutukawa Legal LLP" ||
		a.NZBN != "9429000009999" ||
		a.Contacts.Primary.Name != "Mereana Tama" ||
		a.Contacts.Primary.Role != "Partner" ||
		a.Contacts.Technical.Email != "it@pohutukawa.co.nz" ||
		a.Contacts.Billing.Email != "ap@pohutukawa.co.nz" ||
		a.DeviceLimit != 120 ||
		a.StartDate != "2026-11-15" ||
		len(a.Tags) != 2 {
		t.Fatalf("PgStore CreateClient B-056 fields mismatch: %+v", a)
	}

	b, err := s.CreateClient(msp, Client{Name: "Other Client", Country: "AU"})
	if err != nil {
		t.Fatal(err)
	}

	// Update fields on Client A and verify persistence via GetClient.
	a.DeviceLimit = 150
	a.Contacts.Technical.Email = "secops@pohutukawa.co.nz"
	a.StartDate = ""
	a.Tags = []string{"Wellington", "Legal", "Priority"}
	upd, err := s.UpdateClient(asClient(bg, a.ID), a)
	if err != nil {
		t.Fatalf("UpdateClient: %v", err)
	}
	if upd.DeviceLimit != 150 || upd.Contacts.Technical.Email != "secops@pohutukawa.co.nz" || upd.StartDate != "" || len(upd.Tags) != 3 {
		t.Fatalf("PgStore UpdateClient mismatch: %+v", upd)
	}

	// Tenant B cannot update Tenant A under FORCE RLS.
	if _, err := s.UpdateClient(asClient(bg, b.ID), upd); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Tenant B UpdateClient on Tenant A = %v, want ErrNotFound", err)
	}
}
