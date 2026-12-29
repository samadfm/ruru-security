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
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/ruru-security/ruru/internal/approval"
	"github.com/ruru-security/ruru/internal/server/auth"
	"github.com/ruru-security/ruru/internal/signedcmd"
)

func TestSignedCommandsConsoleAPICreateSignCancelAndAudit(t *testing.T) {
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

	ownerKey := newAPITestKey(t, "cmd-owner-key")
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

	// 1. Register root authenticator public key.
	rootPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	spkiDER, _ := x509.MarshalPKIXPublicKey(&rootPriv.PublicKey)
	// Pinning a root needs a fresh passkey step up, so the plain call is refused.
	recRoot := doJSON(http.MethodPost, "/api/v1/commands/roots", map[string]any{
		"key_id":          "owner-passkey-1",
		"public_key_spki": base64.RawURLEncoding.EncodeToString(spkiDER),
	})
	if recRoot.Code != http.StatusForbidden || !strings.Contains(recRoot.Body.String(), "step_up_required") {
		t.Fatalf("POST /commands/roots without step up = %d: %s", recRoot.Code, recRoot.Body.String())
	}
	if err := store.RegisterRootAuthenticator(ctx, signedcmd.RootAuthenticator{
		KeyID: "owner-passkey-1", AdminID: owner.ID, Algorithm: "ES256",
		PublicKeySPKI: base64.RawURLEncoding.EncodeToString(spkiDER),
	}); err != nil {
		t.Fatal(err)
	}

	// Actions that have their own endpoint cannot be created on the plain commands route.
	for _, dedicated := range []string{signedcmd.ActionScriptRun, signedcmd.ActionSoftwareUninstall, signedcmd.ActionPolicyApply, signedcmd.ActionProcessKill} {
		rec := doJSON(http.MethodPost, "/api/v1/clients/"+client.ID+"/commands", map[string]any{
			"targets": []string{"44444444-4444-4444-8444-444444444444"},
			"action":  dedicated,
			"params":  map[string]any{},
		})
		if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "own page") {
			t.Fatalf("plain commands route accepted %s: %d %s", dedicated, rec.Code, rec.Body.String())
		}
	}

	// 2. Create pending firewall.enable command.
	const devID = "44444444-4444-4444-8444-444444444444"
	if err := store.UpsertDevice(ctx, Device{ID: devID, TenantID: client.ID, Hostname: "ACME-PC", OSName: "Windows 11", Status: "active"}); err != nil {
		t.Fatal(err)
	}
	recCreate := doJSON(http.MethodPost, "/api/v1/clients/"+client.ID+"/commands", map[string]any{
		"targets": []string{devID},
		"action":  signedcmd.ActionFirewallEnable,
		"params":  map[string]any{},
	})
	if recCreate.Code != http.StatusCreated {
		t.Fatalf("POST /commands = %d: %s", recCreate.Code, recCreate.Body.String())
	}
	var created struct {
		Command          SignedCommandRecord `json:"command"`
		CanonicalPayload string              `json:"canonical_payload"`
		ChallengeB64URL  string              `json:"challenge_b64url"`
	}
	if err := json.Unmarshal(recCreate.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	if created.Command.Status != CommandStatusPendingSignatures || created.ChallengeB64URL == "" {
		t.Fatalf("unexpected created command: %+v", created)
	}

	// 3. Attach opaque WebAuthn assertion -> status becomes ready.
	signURL := "/api/v1/clients/" + client.ID + "/commands/" + created.Command.CommandID + "/sign"
	chBytes, err := base64.RawURLEncoding.DecodeString(created.ChallengeB64URL)
	if err != nil || len(chBytes) != 32 {
		t.Fatalf("bad challenge: %v", err)
	}
	var challenge [32]byte
	copy(challenge[:], chBytes)
	good := signTestAssertion(t, "owner-passkey-1", rootPriv, "localhost", "https://localhost:9443", challenge)

	// A key that was never registered is refused and nothing is stored.
	unknown := good
	unknown.KeyID = "never-registered"
	if rec := doJSON(http.MethodPost, signURL, unknown); rec.Code != http.StatusBadRequest {
		t.Fatalf("unknown key sign = %d, want 400: %s", rec.Code, rec.Body.String())
	}
	// A signature from a different private key is refused.
	otherPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	forged := signTestAssertion(t, "owner-passkey-1", otherPriv, "localhost", "https://localhost:9443", challenge)
	if rec := doJSON(http.MethodPost, signURL, forged); rec.Code != http.StatusBadRequest {
		t.Fatalf("forged sign = %d, want 400: %s", rec.Code, rec.Body.String())
	}
	// A signature over a different challenge is refused.
	var wrongCh [32]byte
	wrong := signTestAssertion(t, "owner-passkey-1", rootPriv, "localhost", "https://localhost:9443", wrongCh)
	if rec := doJSON(http.MethodPost, signURL, wrong); rec.Code != http.StatusBadRequest {
		t.Fatalf("wrong challenge sign = %d, want 400: %s", rec.Code, rec.Body.String())
	}
	if cur, err := store.GetSignedCommand(ctx, client.ID, created.Command.CommandID); err != nil || cur.Status != CommandStatusPendingSignatures || len(cur.Envelope.Signatures) != 0 {
		t.Fatalf("refused signatures must not be stored: status=%v sigs=%d err=%v", cur.Status, len(cur.Envelope.Signatures), err)
	}

	recSign := doJSON(http.MethodPost, signURL, good)
	if recSign.Code != http.StatusOK {
		t.Fatalf("POST /commands/{id}/sign = %d: %s", recSign.Code, recSign.Body.String())
	}
	var signedRec SignedCommandRecord
	_ = json.Unmarshal(recSign.Body.Bytes(), &signedRec)
	if signedRec.Status != CommandStatusReady {
		t.Fatalf("status after sign = %q, want ready", signedRec.Status)
	}

	// 4. Cancel command -> cancelled + audit rows keyed by command_id.
	recCancel := doJSON(http.MethodPost, "/api/v1/clients/"+client.ID+"/commands/"+created.Command.CommandID+"/cancel", nil)
	if recCancel.Code != http.StatusOK {
		t.Fatalf("POST /commands/{id}/cancel = %d: %s", recCancel.Code, recCancel.Body.String())
	}
	audits, _ := store.ListAudit(ctx, AuditQuery{ClientID: client.ID, Limit: 20})
	actions := map[string]bool{}
	for _, a := range audits {
		if a.Target == created.Command.CommandID {
			actions[a.Action] = true
		}
	}
	for _, want := range []string{"command.created", "command.signed", "command.cancelled"} {
		if !actions[want] {
			t.Errorf("missing audit action %q for command %s", want, created.Command.CommandID)
		}
	}
}

// signTestAssertion builds a WebAuthn assertion the way a browser passkey would for the given challenge.
func signTestAssertion(t *testing.T, keyID string, priv *ecdsa.PrivateKey, rpID, origin string, challenge [32]byte) signedcmd.Signature {
	t.Helper()
	rpHash := sha256.Sum256([]byte(rpID))
	authData := make([]byte, 37)
	copy(authData[:32], rpHash[:])
	authData[32] = 0x05 // user present and user verified
	binary.BigEndian.PutUint32(authData[33:37], 1)
	cd, err := json.Marshal(map[string]any{
		"type":        "webauthn.get",
		"challenge":   base64.RawURLEncoding.EncodeToString(challenge[:]),
		"origin":      origin,
		"crossOrigin": false,
	})
	if err != nil {
		t.Fatal(err)
	}
	cdHash := sha256.Sum256(cd)
	digest := sha256.Sum256(append(append([]byte(nil), authData...), cdHash[:]...))
	sig, err := ecdsa.SignASN1(rand.Reader, priv, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	return signedcmd.Signature{
		KeyID:             keyID,
		AuthenticatorData: base64.RawURLEncoding.EncodeToString(authData),
		ClientDataJSON:    base64.RawURLEncoding.EncodeToString(cd),
		Signature:         base64.RawURLEncoding.EncodeToString(sig),
	}
}
