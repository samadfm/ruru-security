// SPDX-License-Identifier: AGPL-3.0-only
package api

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/ruru-security/ruru/internal/approval"
	"github.com/ruru-security/ruru/internal/server/auth"
	"github.com/ruru-security/ruru/internal/signedcmd"
)

// TestRMMCommandCannotTargetOtherTenantDevice verifies that creating an RMM
// signed command refuses any target device that is not enrolled in the calling
// client's tenant. A device owned by another tenant (or unknown) returns 404
// so the caller cannot probe devices outside their tenant. The test fails if
// the target-device ownership check in handleCreateSignedCommand is removed:
// without it a command targeting another tenant's device would be created with
// 201 instead of being refused.
func TestRMMCommandCannotTargetOtherTenantDevice(t *testing.T) {
	ctx := context.Background()
	store := NewMemStore()
	clientA, err := store.CreateClient(ctx, Client{Name: "Client A"})
	if err != nil {
		t.Fatal(err)
	}
	clientB, err := store.CreateClient(ctx, Client{Name: "Client B"})
	if err != nil {
		t.Fatal(err)
	}
	// Device A belongs to tenant A; device B belongs to tenant B.
	if err := store.UpsertDevice(ctx, Device{ID: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", TenantID: clientA.ID, Hostname: "DEV-A", OSName: "Windows 11", Status: "active"}); err != nil {
		t.Fatal(err)
	}
	if err := store.UpsertDevice(ctx, Device{ID: "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb", TenantID: clientB.ID, Hostname: "DEV-B", OSName: "Windows 11", Status: "active"}); err != nil {
		t.Fatal(err)
	}

	rp := approval.RelyingParty{ID: "localhost", Origin: "https://localhost:9443"}
	authStore := auth.NewMemStore()
	authSvc, err := auth.NewService(auth.Config{RP: rp, Store: authStore})
	if err != nil {
		t.Fatal(err)
	}
	srv, err := NewServer(Dependencies{
		CanonicalOrigin: "https://localhost:9443",
		AllowedOrigins:  []string{"https://localhost:9443"},
		Store:           store,
		Auth:            authSvc,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Register a root authenticator so command creation is reachable past the
	// "no root authenticator" guard.
	rootPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	spkiDER, _ := x509.MarshalPKIXPublicKey(&rootPriv.PublicKey)
	if err := store.RegisterRootAuthenticator(ctx, signedcmd.RootAuthenticator{
		KeyID:         "root-target-tenant",
		Algorithm:     "Ed25519",
		PublicKeySPKI: base64.RawURLEncoding.EncodeToString(spkiDER),
	}); err != nil {
		t.Fatal(err)
	}

	adminA := &auth.Admin{ID: "admin-a", Email: "admin-a@clienta.test", Role: auth.RoleOwner, TenantIDs: []string{clientA.ID}}
	adminB := &auth.Admin{ID: "admin-b", Email: "admin-b@clientb.test", Role: auth.RoleOwner, TenantIDs: []string{clientB.ID}}

	mkBody := func(targets []string) []byte {
		b, _ := json.Marshal(map[string]any{
			"targets": targets,
			"action":  signedcmd.ActionFirewallEnable,
			"params":  map[string]any{},
		})
		return b
	}
	create := func(adm *auth.Admin, clientID string, targets []string) *httptest.ResponseRecorder {
		t.Helper()
		mux := http.NewServeMux()
		mux.HandleFunc("POST /api/v1/clients/{clientID}/commands", srv.handleCreateSignedCommand)
		req := httptest.NewRequest(http.MethodPost, "/api/v1/clients/"+clientID+"/commands", bytes.NewReader(mkBody(targets)))
		req.Header.Set("Content-Type", "application/json")
		sess := &auth.Session{ID: "sess-target-tenant", AdminID: adm.ID}
		req = req.WithContext(auth.WithPrincipal(req.Context(), sess, adm))
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		return rec
	}

	// Client A admin targeting its own device -> 201.
	rec := create(adminA, clientA.ID, []string{"aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"})
	if rec.Code != http.StatusCreated {
		t.Fatalf("admin A targeting own device = %d: %s, want %d", rec.Code, rec.Body.String(), http.StatusCreated)
	}

	// Client B admin targeting client A's device (another tenant) -> 404 or 403.
	rec = create(adminB, clientB.ID, []string{"aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"})
	if rec.Code != http.StatusNotFound && rec.Code != http.StatusForbidden {
		t.Fatalf("admin B targeting device in tenant A = %d: %s, want %d or %d", rec.Code, rec.Body.String(), http.StatusNotFound, http.StatusForbidden)
	}

	// Client A admin targeting client B's device (another tenant) -> 404 or 403.
	rec = create(adminA, clientA.ID, []string{"bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"})
	if rec.Code != http.StatusNotFound && rec.Code != http.StatusForbidden {
		t.Fatalf("admin A targeting device in tenant B = %d: %s, want %d or %d", rec.Code, rec.Body.String(), http.StatusNotFound, http.StatusForbidden)
	}

	// No command was created for the rejected cross-tenant targets: client B
	// must not have a command targeting client A's device, and client A must
	// not have a command targeting client B's device.
	cmdsB, err := store.ListSignedCommands(ctx, clientB.ID, 10)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range cmdsB {
		for _, tgt := range c.Targets {
			if tgt == "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa" {
				t.Fatalf("command %s created in tenant B targeting tenant A's device %s despite refusal", c.CommandID, tgt)
			}
		}
	}
	cmdsA, err := store.ListSignedCommands(ctx, clientA.ID, 10)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range cmdsA {
		for _, tgt := range c.Targets {
			if tgt == "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb" {
				t.Fatalf("command %s created in tenant A targeting tenant B's device %s despite refusal", c.CommandID, tgt)
			}
		}
	}
}
