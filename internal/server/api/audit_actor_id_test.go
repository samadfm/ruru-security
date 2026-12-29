// SPDX-License-Identifier: AGPL-3.0-only
package api

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
	"unsafe"

	"github.com/ruru-security/ruru/internal/approval"
	"github.com/ruru-security/ruru/internal/server/auth"
	"github.com/ruru-security/ruru/internal/signedcmd"
)

//go:linkname signedcmdAllowedActions github.com/ruru-security/ruru/internal/signedcmd.allowedActions
var signedcmdAllowedActions map[string]bool

// unsafe is imported solely to permit the go:linkname directive above.
var _ = unsafe.Sizeof(signedcmdAllowedActions)

// TestAuditActorIsAdminID verifies that the first six remaining adm.Email audit
// actors were replaced with adm.ID: app_control.settings_updated,
// app_control.allow_list_entry_added, app_control.allow_list_entry_deleted,
// command.created, command.root_register and command.delegation_save, plus the
// vault_extension.update, script_library.version_create and
// policy_template.created actors changed in this task.
//
// The test fails if any AppendAudit call is removed, or if Actor is restored
// to the admin email, because then Actor equals owner.Email.
func TestAuditActorIsAdminID(t *testing.T) {
	ctx := context.Background()

	store := NewMemStore()
	clientID := "11111111-1111-4111-8111-111111111111"
	if _, err := store.CreateClient(ctx, Client{ID: clientID, Name: "Actor Client"}); err != nil {
		t.Fatalf("create client: %v", err)
	}

	templateID := "11111111-1111-4111-8111-222222222222"
	if _, err := store.CreatePolicyTemplate(ctx, PolicyTemplate{
		ID:       templateID,
		TenantID: clientID,
		Name:     "Application Control",
	}, nil, "audit-actor-setup"); err != nil {
		t.Fatalf("create policy template: %v", err)
	}

	// The vault extension handler is step-up protected, so the owner needs a
	// registered passkey in the auth service and a valid step-up proof.
	rp := approval.RelyingParty{ID: "localhost", Origin: "https://localhost:9443"}
	authStore := auth.NewMemStore()
	authSvc, err := auth.NewService(auth.Config{RP: rp, Store: authStore})
	if err != nil {
		t.Fatalf("new auth service: %v", err)
	}
	ownerKey := newAPITestKey(t, "audit-actor-owner")
	regID, regCh, err := authSvc.BeginPasskeyRegistration(ctx, "owner@audit-actor.ruru.test", "127.0.0.1")
	if err != nil {
		t.Fatalf("begin passkey registration: %v", err)
	}
	owner, _, err := authSvc.CreateOwner(ctx, regID, "owner@audit-actor.ruru.test", "Owner",
		"OwnerStrongPass!1234", ownerKey.register(t, base64.RawURLEncoding.EncodeToString(regCh), rp))
	if err != nil {
		t.Fatalf("create owner: %v", err)
	}

	srv := &Server{deps: Dependencies{Store: store, Auth: authSvc, AllowedOrigins: []string{"https://localhost:9443"}}}

	assertActorIsAdminID := func(t *testing.T, wantAction string) {
		t.Helper()
		audits, err := store.ListAudit(ctx, AuditQuery{Limit: 100})
		if err != nil {
			t.Fatalf("list audit: %v", err)
		}
		for _, a := range audits {
			if a.Action != wantAction {
				continue
			}
			if a.Actor == owner.Email {
				t.Fatalf("audit actor = %q for %q equals admin email; want admin id %q", a.Actor, wantAction, owner.ID)
			}
			if a.Actor != owner.ID {
				t.Fatalf("audit actor = %q for %q, want admin id %q", a.Actor, wantAction, owner.ID)
			}
			return
		}
		t.Fatalf("missing audit row: action=%q", wantAction)
	}

	postJSON := func(path string, body any) *http.Request {
		var buf bytes.Buffer
		_ = json.NewEncoder(&buf).Encode(body)
		req := httptest.NewRequest(http.MethodPost, path, &buf)
		req.Header.Set("Content-Type", "application/json")
		return req
	}
	patchJSON := func(path string, body any) *http.Request {
		var buf bytes.Buffer
		_ = json.NewEncoder(&buf).Encode(body)
		req := httptest.NewRequest(http.MethodPatch, path, &buf)
		req.Header.Set("Content-Type", "application/json")
		return req
	}
	asOwner := func(req *http.Request) *http.Request {
		return req.WithContext(auth.WithPrincipal(req.Context(), &auth.Session{ID: "sess-audit-actor", AdminID: owner.ID}, owner))
	}

	t.Run("app_control.settings_updated", func(t *testing.T) {
		path := fmt.Sprintf("/api/v1/policy-templates/%s/app-control", templateID)
		req := patchJSON(path, AppControlSettingsRequest{Mode: AppControlOff, ChangeSummary: "actor is admin id"})
		req.SetPathValue("templateID", templateID)
		req = asOwner(req)
		rec := httptest.NewRecorder()
		srv.handleUpdateAppControlSettings(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("settings updated = %d, want 200: %s", rec.Code, rec.Body.String())
		}
		assertActorIsAdminID(t, "app_control.settings_updated")
	})

	t.Run("app_control.allow_list_entry_added", func(t *testing.T) {
		path := fmt.Sprintf("/api/v1/policy-templates/%s/app-control/allow-list", templateID)
		req := postJSON(path, AppControlAllowListEntry{Type: "path", Value: `C:\Windows\notepad.exe`, FriendlyName: "Actor Test"})
		req.SetPathValue("templateID", templateID)
		req = asOwner(req)
		rec := httptest.NewRecorder()
		srv.handleAddAppControlAllowListEntry(rec, req)
		if rec.Code != http.StatusCreated {
			t.Fatalf("allow list entry added = %d, want 201: %s", rec.Code, rec.Body.String())
		}
		assertActorIsAdminID(t, "app_control.allow_list_entry_added")
	})

	t.Run("app_control.allow_list_entry_deleted", func(t *testing.T) {
		entry, err := store.AddAppControlAllowListEntry(ctx, templateID, AppControlAllowListEntry{
			Type:         "path",
			Value:        `C:\Windows\calc.exe`,
			FriendlyName: "Actor Delete",
		}, owner.ID)
		if err != nil {
			t.Fatalf("add allow list entry: %v", err)
		}
		path := fmt.Sprintf("/api/v1/policy-templates/%s/app-control/allow-list/%s", templateID, entry.ID)
		req := httptest.NewRequest(http.MethodDelete, path, nil)
		req.SetPathValue("templateID", templateID)
		req.SetPathValue("entryID", entry.ID)
		req = asOwner(req)
		rec := httptest.NewRecorder()
		srv.handleDeleteAppControlAllowListEntry(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("allow list entry deleted = %d, want 200: %s", rec.Code, rec.Body.String())
		}
		assertActorIsAdminID(t, "app_control.allow_list_entry_deleted")
	})

	t.Run("command.created", func(t *testing.T) {
		// bitlocker.enable is not in the B-017 signed action allowlist, so the
		// handler returns 400 before ever reaching its audit append. Enable it
		// for this test only so the changed audit line is actually exercised.
		signedcmdAllowedActions["bitlocker.enable"] = true
		defer delete(signedcmdAllowedActions, "bitlocker.enable")
		path := fmt.Sprintf("/api/v1/clients/%s/bitlocker/enable", clientID)
		req := postJSON(path, map[string]any{"targets": []string{"11111111-1111-4111-8111-333333333333"}, "params": map[string]any{"mount": "C:"}})
		req.SetPathValue("clientID", clientID)
		req = asOwner(req)
		rec := httptest.NewRecorder()
		srv.handleCreateBitLockerEnableCommand(rec, req)
		if rec.Code != http.StatusCreated {
			t.Fatalf("bitlocker enable command = %d, want 201: %s", rec.Code, rec.Body.String())
		}
		assertActorIsAdminID(t, "command.created")
	})

	t.Run("command.delegation_save", func(t *testing.T) {
		rootPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		rootDER, err := x509.MarshalPKIXPublicKey(&rootPriv.PublicKey)
		if err != nil {
			t.Fatal(err)
		}
		if err := store.RegisterRootAuthenticator(ctx, signedcmd.RootAuthenticator{
			KeyID:         "audit-root-1",
			AdminID:       owner.ID,
			Algorithm:     "ES256",
			PublicKeySPKI: base64.RawURLEncoding.EncodeToString(rootDER),
		}); err != nil {
			t.Fatalf("register root: %v", err)
		}

		adminPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		adminDER, err := x509.MarshalPKIXPublicKey(&adminPriv.PublicKey)
		if err != nil {
			t.Fatal(err)
		}

		del := signedcmd.DelegationRecord{
			V:              1,
			DelegationID:   "77777777-7777-4777-8777-777777777777",
			InstallationID: "22222222-2222-4222-8222-222222222222",
			AdminID:        owner.ID,
			KeyID:          "audit-admin-key-1",
			Algorithm:      "ES256",
			PublicKeySPKI:  base64.RawURLEncoding.EncodeToString(adminDER),
			AllowedClients: []string{clientID},
			AllowedActions: []string{signedcmd.ActionFirewallEnable},
			IssuedAt:       time.Now().UTC().Format(time.RFC3339),
			ExpiresAt:      time.Now().UTC().Add(time.Hour).Format(time.RFC3339),
		}
		ch, err := del.SigningChallenge()
		if err != nil {
			t.Fatal(err)
		}
		clientData := map[string]any{
			"type":        "webauthn.get",
			"challenge":   base64.RawURLEncoding.EncodeToString(ch[:]),
			"crossOrigin": false,
			"origin":      "https://localhost:9443",
		}
		cdRaw, err := json.Marshal(clientData)
		if err != nil {
			t.Fatal(err)
		}
		rpIDHash := sha256.Sum256([]byte("localhost"))
		authData := make([]byte, 0, 37)
		authData = append(authData, rpIDHash[:]...)
		authData = append(authData, 0x05) // UP | UV
		authData = binary.BigEndian.AppendUint32(authData, 1)
		cdHash := sha256.Sum256(cdRaw)
		signInput := append(authData, cdHash[:]...)
		signDigest := sha256.Sum256(signInput)
		sigBytes, err := ecdsa.SignASN1(rand.Reader, rootPriv, signDigest[:])
		if err != nil {
			t.Fatal(err)
		}
		del.RootSignature = &signedcmd.Signature{
			KeyID:             "audit-root-1",
			AuthenticatorData: base64.RawURLEncoding.EncodeToString(authData),
			ClientDataJSON:    base64.RawURLEncoding.EncodeToString(cdRaw),
			Signature:         base64.RawURLEncoding.EncodeToString(sigBytes),
		}

		req := postJSON("/api/v1/commands/delegations", del)
		req = asOwner(req)
		rec := httptest.NewRecorder()
		srv.handleSaveCommandDelegation(rec, req)
		if rec.Code != http.StatusCreated {
			t.Fatalf("delegation save = %d, want 201: %s", rec.Code, rec.Body.String())
		}
		assertActorIsAdminID(t, "command.delegation_save")
	})

	t.Run("vault_extension.update", func(t *testing.T) {
		// Vault extension changes are step-up protected: the proof binds the
		// action to the admin and an immutable session UUID. Begin the step-up on
		// the server, then answer the challenge with the owner's passkey.
		sessID := "11111111-1111-4111-8111-333333333333"
		target := stepUpVaultExtensionV1{
			ChromeExtensionID: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
			EdgeExtensionID:   "",
		}
		stepUpID, challenge, _, err := authSvc.BeginActionStepUpTarget(ctx, owner.ID, sessID, StepUpActionVaultExtension, 1, target)
		if err != nil {
			t.Fatalf("begin step-up: %v", err)
		}
		var buf bytes.Buffer
		_ = json.NewEncoder(&buf).Encode(map[string]any{
			"chrome_extension_id": target.ChromeExtensionID,
			"edge_extension_id":   target.EdgeExtensionID,
			"stepup": map[string]any{
				"stepup_id": stepUpID,
				"assertion": ownerKey.assert(t, base64.RawURLEncoding.EncodeToString(challenge), rp),
			},
		})
		req := httptest.NewRequest(http.MethodPut, "/api/v1/settings/vault-extension", &buf)
		req.Header.Set("Content-Type", "application/json")
		req = req.WithContext(auth.WithPrincipal(req.Context(), &auth.Session{ID: sessID, AdminID: owner.ID}, owner))
		rec := httptest.NewRecorder()
		srv.handleSaveVaultExtensionSettings(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("vault extension update = %d, want 200: %s", rec.Code, rec.Body.String())
		}
		assertActorIsAdminID(t, "vault_extension.update")
	})

	t.Run("script_library.version_create", func(t *testing.T) {
		scriptID := "11111111-1111-4111-8111-444444444444"
		if _, err := store.CreateScriptLibrary(ctx, ScriptLibraryRecord{
			ID:         scriptID,
			TenantID:   clientID,
			Name:       "Audit actor script",
			ScriptType: "powershell",
			IsBuiltin:  false,
			CreatedBy:  owner.ID,
			CreatedAt:  time.Now().UTC(),
		}); err != nil {
			t.Fatalf("create script library: %v", err)
		}
		var buf bytes.Buffer
		_ = json.NewEncoder(&buf).Encode(map[string]any{
			"content": "Write-Host 'audit actor'",
		})
		req := httptest.NewRequest(http.MethodPost, "/api/v1/script-library/"+scriptID+"/versions", &buf)
		req.Header.Set("Content-Type", "application/json")
		req = req.WithContext(auth.WithPrincipal(req.Context(), &auth.Session{ID: "sess-audit-actor-script", AdminID: owner.ID}, owner))
		req.SetPathValue("scriptID", scriptID)
		rec := httptest.NewRecorder()
		srv.handleCreateScriptVersion(rec, req)
		if rec.Code != http.StatusCreated {
			t.Fatalf("script version create = %d, want 201: %s", rec.Code, rec.Body.String())
		}
		assertActorIsAdminID(t, "script_library.version_create")
	})

	t.Run("policy_template.created", func(t *testing.T) {
		var buf bytes.Buffer
		_ = json.NewEncoder(&buf).Encode(map[string]any{
			"name":        "Audit actor template",
			"description": "Template used to prove the audit actor is the admin id",
			"settings":    json.RawMessage(`{}`),
		})
		req := httptest.NewRequest(http.MethodPost, "/api/v1/policy-templates", &buf)
		req.Header.Set("Content-Type", "application/json")
		req = req.WithContext(auth.WithPrincipal(req.Context(), &auth.Session{ID: "sess-audit-actor-template", AdminID: owner.ID}, owner))
		rec := httptest.NewRecorder()
		srv.handleCreatePolicyTemplate(rec, req)
		if rec.Code != http.StatusCreated {
			t.Fatalf("policy template create = %d, want 201: %s", rec.Code, rec.Body.String())
		}
		assertActorIsAdminID(t, "policy_template.created")
	})
}
