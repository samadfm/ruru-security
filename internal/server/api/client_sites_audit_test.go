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

	"github.com/ruru-security/ruru/internal/approval"
	"github.com/ruru-security/ruru/internal/server/auth"
)

// TestSiteAuditEvents verifies that site create, update and delete write
// site.created, site.updated and site.deleted audit entries with the admin id,
// client id and site id. If any AppendAudit call is removed from the create,
// update or delete handler, this test fails because no matching audit row exists.
func TestSiteAuditEvents(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	now := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
	rp := approval.RelyingParty{ID: "localhost", Origin: "https://localhost:9443"}
	authStore := auth.NewMemStore()
	authSvc, err := auth.NewService(auth.Config{
		RP:              rp,
		Store:           authStore,
		Now:             func() time.Time { return now },
		BreachedChecker: auth.NewDefaultBreachedChecker(),
	})
	if err != nil {
		t.Fatalf("auth.NewService: %v", err)
	}
	store := NewMemStore()
	srv, err := NewServer(Dependencies{
		CanonicalOrigin: rp.Origin,
		AllowedOrigins:  []string{rp.Origin},
		Now:             func() time.Time { return now },
		Store:           store,
		Auth:            authSvc,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	ownerKey := newAPITestKey(t, "site-audit-owner")
	regID, regCh, err := authSvc.BeginPasskeyRegistration(ctx, "audit-admin@ruru.local", "127.0.0.1:4200")
	if err != nil {
		t.Fatalf("BeginPasskeyRegistration: %v", err)
	}
	admin, _, err := authSvc.CreateOwner(ctx, regID, "audit-admin@ruru.local", "Audit Owner", "OwnerStrongPass!1234",
		ownerKey.register(t, base64.RawURLEncoding.EncodeToString(regCh), rp))
	if err != nil {
		t.Fatalf("CreateOwner: %v", err)
	}
	cookieTok, sess, err := authSvc.RotateSession(ctx, admin.ID, "", "", "127.0.0.1:4200", false)
	if err != nil {
		t.Fatalf("RotateSession: %v", err)
	}
	csrfTok := auth.CSRFTokenForSession(sess)

	clientID := "11111111-2222-4333-8444-555555555555"
	if _, err := store.CreateClient(ctx, Client{ID: clientID, Name: "Audit Client"}); err != nil {
		t.Fatalf("create client: %v", err)
	}

	serve := func(method, path string, body any) *httptest.ResponseRecorder {
		var buf bytes.Buffer
		if body != nil {
			_ = json.NewEncoder(&buf).Encode(body)
		}
		r := httptest.NewRequest(method, path, &buf)
		r.AddCookie(auth.BuildSessionCookie(cookieTok))
		r.Header.Set("Origin", rp.Origin)
		r.Header.Set("Sec-Fetch-Site", "same-origin")
		r.Header.Set(auth.RequestHeaderName, auth.RequestHeaderValue)
		r.Header.Set(auth.CSRFHeaderName, csrfTok)
		if body != nil {
			r.Header.Set("Content-Type", "application/json")
		}
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, r)
		return rec
	}

	siteID := ""
	// create writes site.created with admin id, client id and site id
	rec := serve(http.MethodPost, "/api/v1/clients/"+clientID+"/sites", map[string]any{
		"name": "Auckland HQ",
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("create site = %d, want 201: %s", rec.Code, rec.Body.String())
	}
	var created struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil {
		t.Fatalf("parse create response: %v", err)
	}
	siteID = created.ID
	if siteID == "" {
		t.Fatal("expected non-empty site id")
	}

	// update writes site.updated
	rec = serve(http.MethodPatch, "/api/v1/clients/"+clientID+"/sites/"+siteID, map[string]any{
		"name": "Auckland Main Office",
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("rename site = %d, want 200: %s", rec.Code, rec.Body.String())
	}

	// delete writes site.deleted (with passkey step-up)
	suRec := serve(http.MethodPost, "/api/v1/auth/stepup/begin", map[string]any{
		"action_type": StepUpActionSiteDelete,
		"payload":     map[string]any{"client_id": clientID, "site_id": siteID},
	})
	if suRec.Code != http.StatusOK {
		t.Fatalf("stepup/begin = %d: %s", suRec.Code, suRec.Body.String())
	}
	var suOut struct {
		StepUpID  string `json:"stepup_id"`
		Challenge string `json:"challenge"`
	}
	_ = json.Unmarshal(suRec.Body.Bytes(), &suOut)
	rec = serve(http.MethodDelete, "/api/v1/clients/"+clientID+"/sites/"+siteID, map[string]any{
		"stepup": &auth.ActionStepUpProof{
			StepUpID:  suOut.StepUpID,
			Assertion: ownerKey.assert(t, suOut.Challenge, rp),
		},
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("delete site = %d, want 200: %s", rec.Code, rec.Body.String())
	}

	audits, err := store.ListAudit(context.Background(), AuditQuery{ClientID: clientID})
	if err != nil {
		t.Fatalf("ListAudit: %v", err)
	}

	want := []struct {
		action string
		target string
	}{
		{action: "site.created", target: siteID},
		{action: "site.updated", target: siteID},
		{action: "site.deleted", target: siteID},
	}
	for _, w := range want {
		found := false
		for _, a := range audits {
			if a.Action == w.action && a.Target == w.target {
				if a.Actor != admin.ID {
					t.Fatalf("audit actor = %q for %s, want admin id %q", a.Actor, w.action, admin.ID)
				}
				if a.ClientID != clientID {
					t.Fatalf("audit client_id = %q for %s, want %q", a.ClientID, w.action, clientID)
				}
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("no %s audit entry found with target %q", w.action, w.target)
		}
	}
}
