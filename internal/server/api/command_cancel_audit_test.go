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

// TestCancelSignedCommandWritesAuditAndRejectsSecondCancel verifies that
// cancelling a pending signed command writes a command.cancelled audit row
// carrying the actor and the command id, and that repeating the cancel
// returns a conflict because the command is already cancelled.
func TestCancelSignedCommandWritesAuditAndRejectsSecondCancel(t *testing.T) {
	ctx := context.Background()
	rp := approval.RelyingParty{ID: "localhost", Origin: "https://localhost:9443"}
	authStore := auth.NewMemStore()
	authSvc, err := auth.NewService(auth.Config{RP: rp, Store: authStore})
	if err != nil {
		t.Fatal(err)
	}
	store := NewMemStore()
	client, err := store.CreateClient(ctx, Client{Name: "Acme Ltd"})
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

	ownerKey := newAPITestKey(t, "cmd-cancel-audit-owner")
	regID, regCh, err := authSvc.BeginPasskeyRegistration(ctx, "owner@ruru.local", "127.0.0.1:4200")
	if err != nil {
		t.Fatal(err)
	}
	owner, _, err := authSvc.CreateOwner(ctx, regID, "owner@ruru.local", "Owner", "", ownerKey.register(t, base64.RawURLEncoding.EncodeToString(regCh), rp))
	if err != nil {
		t.Fatal(err)
	}
	ownerCookie, ownerSess, err := authSvc.RotateSession(ctx, owner.ID, "", "", "127.0.0.1:4200", false)
	if err != nil {
		t.Fatal(err)
	}
	ownerCSRF := auth.CSRFTokenForSession(ownerSess)

	// Pin a root key directly (bypasses the step-up gate, same as the existing
	// command flow test).
	rootPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	spkiDER, _ := x509.MarshalPKIXPublicKey(&rootPriv.PublicKey)
	if err := store.RegisterRootAuthenticator(ctx, signedcmd.RootAuthenticator{
		KeyID:         "owner-passkey-1",
		AdminID:       owner.ID,
		Algorithm:     "ES256",
		PublicKeySPKI: base64.RawURLEncoding.EncodeToString(spkiDER),
	}); err != nil {
		t.Fatal(err)
	}

	const devID = "44444444-4444-4444-8444-444444444444"
	if err := store.UpsertDevice(ctx, Device{ID: devID, TenantID: client.ID, Hostname: "ACME-PC", OSName: "Windows 11", Status: "active"}); err != nil {
		t.Fatal(err)
	}

	doJSON := func(method, path string, body any) *httptest.ResponseRecorder {
		t.Helper()
		var buf bytes.Buffer
		if body != nil {
			_ = json.NewEncoder(&buf).Encode(body)
		}
		req := httptest.NewRequest(method, path, &buf)
		req.Header.Set("Origin", "https://localhost:9443")
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		req.Header.Set("Sec-Fetch-Mode", "cors")
		req.Header.Set("X-Ruru-Request", "1")
		req.Header.Set("Content-Type", "application/json")
		req.AddCookie(&http.Cookie{Name: auth.SessionCookieName, Value: ownerCookie})
		req.Header.Set(auth.CSRFHeaderName, ownerCSRF)
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		return rec
	}

	// Create a pending firewall.enable command.
	recCreate := doJSON(http.MethodPost, "/api/v1/clients/"+client.ID+"/commands", map[string]any{
		"targets": []string{devID},
		"action":  signedcmd.ActionFirewallEnable,
		"params":  map[string]any{},
	})
	if recCreate.Code != http.StatusCreated {
		t.Fatalf("POST /commands = %d: %s", recCreate.Code, recCreate.Body.String())
	}
	var created struct {
		Command SignedCommandRecord `json:"command"`
	}
	if err := json.Unmarshal(recCreate.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	if created.Command.Status != CommandStatusPendingSignatures {
		t.Fatalf("unexpected command status %q", created.Command.Status)
	}

	// First cancel -> 200 and an audit row with the actor and command id.
	recCancel := doJSON(http.MethodPost, "/api/v1/clients/"+client.ID+"/commands/"+created.Command.CommandID+"/cancel", nil)
	if recCancel.Code != http.StatusOK {
		t.Fatalf("POST /commands/{id}/cancel = %d: %s", recCancel.Code, recCancel.Body.String())
	}

	audits, err := store.ListAudit(ctx, AuditQuery{ClientID: client.ID, Limit: 20})
	if err != nil {
		t.Fatal(err)
	}
	var cancelled *AuditEntry
	for i := range audits {
		a := &audits[i]
		if a.Action == "command.cancelled" && a.Target == created.Command.CommandID {
			cancelled = a
			break
		}
	}
	if cancelled == nil {
		t.Fatalf("missing command.cancelled audit row for command %s", created.Command.CommandID)
	}
	if cancelled.Actor != owner.Email {
		t.Fatalf("audit actor = %q, want owner email %q", cancelled.Actor, owner.Email)
	}
	if cancelled.ClientID != client.ID {
		t.Fatalf("audit client id = %q, want %q", cancelled.ClientID, client.ID)
	}

	// Second cancel -> conflict because the command is already cancelled.
	recCancel2 := doJSON(http.MethodPost, "/api/v1/clients/"+client.ID+"/commands/"+created.Command.CommandID+"/cancel", nil)
	if recCancel2.Code != http.StatusConflict {
		t.Fatalf("second POST /commands/{id}/cancel = %d, want 409: %s", recCancel2.Code, recCancel2.Body.String())
	}
}
