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

func TestClientMSPNotesNeverAccessibleByClientRolesAndNeverInClientAPI(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 8, 6, 30, 0, 0, time.UTC)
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

	ownerKey := newAPITestKey(t, "b056-notes-owner")
	regID, regCh, _ := authSvc.BeginPasskeyRegistration(ctx, "owner@ruru.local", "127.0.0.1:4200")
	owner, _, err := authSvc.CreateOwner(ctx, regID, "owner@ruru.local", "Owner", "OwnerStrongPass!1234", ownerKey.register(t, base64.RawURLEncoding.EncodeToString(regCh), rp))
	if err != nil {
		t.Fatal(err)
	}
	ownerCk, ownerSess, _ := authSvc.RotateSession(ctx, owner.ID, "", "", "127.0.0.1:4200", false)
	ownerCSRF := auth.CSRFTokenForSession(ownerSess)

	clientA, err := memStore.CreateClient(ctx, Client{Name: "Tui Manufacturing", Country: "NZ"})
	if err != nil {
		t.Fatal(err)
	}

	mintAdminSession := func(email string, role auth.Role, tenants []string) (string, string, *auth.Admin) {
		t.Helper()
		tok, _, err := authSvc.CreateInvite(ctx, owner.ID, email, role, tenants)
		if err != nil {
			t.Fatalf("CreateInvite(%s): %v", email, err)
		}
		key := newAPITestKey(t, "key-"+email)
		rID, rCh, _, _, err := authSvc.BeginInviteAcceptance(ctx, tok, "127.0.0.1:4210")
		if err != nil {
			t.Fatalf("BeginInviteAcceptance(%s): %v", email, err)
		}
		adm, err := authSvc.AcceptInvite(ctx, rID, tok, email, "StrongInvitePass!1234", key.register(t, base64.RawURLEncoding.EncodeToString(rCh), rp))
		if err != nil {
			t.Fatalf("AcceptInvite(%s): %v", email, err)
		}
		ck, sess, err := authSvc.RotateSession(ctx, adm.ID, "", "", "127.0.0.1:4210", false)
		if err != nil {
			t.Fatalf("RotateSession(%s): %v", email, err)
		}
		return ck, auth.CSRFTokenForSession(sess), adm
	}

	mspCk, mspCSRF, _ := mintAdminSession("msp-tech@ruru.local", auth.RoleMSPAdmin, nil)
	caCk, caCSRF, clientAdmin := mintAdminSession("it-admin@tui.co.nz", auth.RoleClientAdmin, []string{clientA.ID})
	cvCk, cvCSRF, clientViewer := mintAdminSession("viewer@tui.co.nz", auth.RoleViewer, []string{clientA.ID})

	doReq := func(ck, csrf, method, path string, body any) *httptest.ResponseRecorder {
		t.Helper()
		var buf bytes.Buffer
		if body != nil {
			_ = json.NewEncoder(&buf).Encode(body)
		}
		req := httptest.NewRequest(method, path, &buf)
		if ck != "" {
			req.AddCookie(auth.BuildSessionCookie(ck))
		}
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

	secretNote := "MSP-CONFIDENTIAL-9941: Contract renewal negotiation in March, escalate direct to Sam."

	// 1. Owner and MSP Admin can write and read MSP notes; overlong (>10000) or control chars fail with 400.
	if bad := doReq(ownerCk, ownerCSRF, http.MethodPut, "/api/v1/clients/"+clientA.ID+"/msp-notes", map[string]any{
		"notes": strings.Repeat("N", 10001),
	}); bad.Code != http.StatusBadRequest {
		t.Fatalf("overlong MSP notes = %d, want 400", bad.Code)
	}

	putRec := doReq(mspCk, mspCSRF, http.MethodPut, "/api/v1/clients/"+clientA.ID+"/msp-notes", map[string]any{
		"notes": secretNote,
	})
	if putRec.Code != http.StatusOK {
		t.Fatalf("MSP Admin save MSP notes = %d: %s", putRec.Code, putRec.Body.String())
	}

	getOwner := doReq(ownerCk, "", http.MethodGet, "/api/v1/clients/"+clientA.ID+"/msp-notes", nil)
	if getOwner.Code != http.StatusOK {
		t.Fatalf("Owner get MSP notes = %d: %s", getOwner.Code, getOwner.Body.String())
	}
	var gotNotes ClientMSPNotes
	_ = json.Unmarshal(getOwner.Body.Bytes(), &gotNotes)
	if gotNotes.Notes != secretNote || gotNotes.UpdatedBy != "msp-tech@ruru.local" {
		t.Fatalf("unexpected MSP notes: %+v", gotNotes)
	}

	// 2. NO Client role (neither client_admin nor viewer, even when scoped to clientA!) can EVER read or write MSP notes.
	for _, actor := range []struct {
		label string
		ck    string
		csrf  string
		adm   *auth.Admin
	}{
		{"client_admin", caCk, caCSRF, clientAdmin},
		{"viewer", cvCk, cvCSRF, clientViewer},
	} {
		rGet := doReq(actor.ck, "", http.MethodGet, "/api/v1/clients/"+clientA.ID+"/msp-notes", nil)
		if rGet.Code != http.StatusForbidden {
			t.Fatalf("%s GET msp-notes = %d, want 403", actor.label, rGet.Code)
		}
		if strings.Contains(rGet.Body.String(), "MSP-CONFIDENTIAL") {
			t.Fatalf("%s GET msp-notes leaked note text!", actor.label)
		}
		rPut := doReq(actor.ck, actor.csrf, http.MethodPut, "/api/v1/clients/"+clientA.ID+"/msp-notes", map[string]any{"notes": "overwrite"})
		if rPut.Code != http.StatusForbidden {
			t.Fatalf("%s PUT msp-notes = %d, want 403", actor.label, rPut.Code)
		}
		// Direct Store call carrying a Client-role principal in context MUST also fail with ErrNoScope.
		clientCtx := auth.WithPrincipal(ctx, &auth.Session{AdminID: actor.adm.ID}, actor.adm)
		if _, err := memStore.GetClientMSPNotes(clientCtx, clientA.ID); !errors.Is(err, ErrNoScope) {
			t.Fatalf("Store.GetClientMSPNotes(%s) = %v, want ErrNoScope", actor.label, err)
		}
		if _, err := memStore.SaveClientMSPNotes(clientCtx, clientA.ID, "tamper", actor.adm.Email, now); !errors.Is(err, ErrNoScope) {
			t.Fatalf("Store.SaveClientMSPNotes(%s) = %v, want ErrNoScope", actor.label, err)
		}
	}

	// 3. The Client API (/api/v1/clients, /api/v1/clients/{id}, PATCH, /dashboard) NEVER returns MSP notes for ANY role.
	for _, caller := range []struct {
		label string
		ck    string
		csrf  string
	}{
		{"owner", ownerCk, ownerCSRF},
		{"msp_admin", mspCk, mspCSRF},
		{"client_admin", caCk, caCSRF},
		{"viewer", cvCk, cvCSRF},
	} {
		for _, ep := range []string{
			"/api/v1/clients",
			"/api/v1/clients/" + clientA.ID,
			"/api/v1/clients/" + clientA.ID + "/dashboard",
		} {
			res := doReq(caller.ck, "", http.MethodGet, ep, nil)
			if res.Code != http.StatusOK {
				t.Fatalf("%s GET %s = %d", caller.label, ep, res.Code)
			}
			if strings.Contains(res.Body.String(), "MSP-CONFIDENTIAL") || strings.Contains(res.Body.String(), "msp_notes") {
				t.Fatalf("%s GET %s leaked MSP notes: %s", caller.label, ep, res.Body.String())
			}
		}
	}

	// Audit log must also never contain the confidential note text.
	auditRes := doReq(ownerCk, "", http.MethodGet, "/api/v1/audit", nil)
	if strings.Contains(auditRes.Body.String(), "MSP-CONFIDENTIAL") {
		t.Fatalf("audit log leaked MSP note text: %s", auditRes.Body.String())
	}
}

func TestPgStoreClientMSPNotesRoleCheckAndRLS(t *testing.T) {
	s := newPg(t)
	bg := context.Background()
	msp := asMSP(bg)
	now := time.Now().UTC().Truncate(time.Second)

	a, err := s.CreateClient(msp, Client{Name: "Notes Tenant A", Country: "NZ"})
	if err != nil {
		t.Fatal(err)
	}
	b, err := s.CreateClient(msp, Client{Name: "Notes Tenant B", Country: "NZ"})
	if err != nil {
		t.Fatal(err)
	}

	// Empty default before first write.
	empty, err := s.GetClientMSPNotes(msp, a.ID)
	if err != nil || empty.Notes != "" {
		t.Fatalf("initial GetClientMSPNotes = (%+v, %v), want empty", empty, err)
	}

	// MSP scope can save and read back notes on Tenant A; Tenant B notes remain empty.
	saved, err := s.SaveClientMSPNotes(msp, a.ID, "CONFIDENTIAL: Escalate after-hours pages to NOC.", "owner@ruru.local", now)
	if err != nil || saved.Notes == "" || saved.UpdatedBy != "owner@ruru.local" {
		t.Fatalf("SaveClientMSPNotes = (%+v, %v)", saved, err)
	}
	otherNotes, err := s.GetClientMSPNotes(msp, b.ID)
	if err != nil || otherNotes.Notes != "" {
		t.Fatalf("Tenant B MSP notes = (%+v, %v), want empty", otherNotes, err)
	}

	// Client scope (all=false) MUST NEVER read or write client_msp_notes, even for their own tenant!
	if _, err := s.GetClientMSPNotes(asClient(bg, a.ID), a.ID); !errors.Is(err, ErrNoScope) {
		t.Fatalf("Client scope GetClientMSPNotes = %v, want ErrNoScope", err)
	}
	if _, err := s.SaveClientMSPNotes(asClient(bg, a.ID), a.ID, "tamper", "client@a", now); !errors.Is(err, ErrNoScope) {
		t.Fatalf("Client scope SaveClientMSPNotes = %v, want ErrNoScope", err)
	}

	// GetClient and ListClients never expose MSP notes.
	gotClient, err := s.GetClient(asClient(bg, a.ID), a.ID)
	if err != nil {
		t.Fatal(err)
	}
	rawJSON, _ := json.Marshal(gotClient)
	if strings.Contains(string(rawJSON), "CONFIDENTIAL") {
		t.Fatalf("GetClient JSON leaked MSP notes: %s", string(rawJSON))
	}
}
