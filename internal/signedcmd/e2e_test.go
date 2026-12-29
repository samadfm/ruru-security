// SPDX-License-Identifier: AGPL-3.0-only
package signedcmd_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"testing"
	"time"

	"github.com/ruru-security/ruru/internal/server/api"
	"github.com/ruru-security/ruru/internal/signedcmd"
)

func makeE2EAssertion(t *testing.T, keyID string, priv *ecdsa.PrivateKey, rpID, origin string, challenge [32]byte, sc uint32) signedcmd.Signature {
	t.Helper()
	rpHash := sha256.Sum256([]byte(rpID))
	authData := make([]byte, 37)
	copy(authData[:32], rpHash[:])
	authData[32] = 0x05 // UP | UV
	binary.BigEndian.PutUint32(authData[33:37], sc)
	cdRaw, err := json.Marshal(map[string]any{
		"type":      "webauthn.get",
		"challenge": base64.RawURLEncoding.EncodeToString(challenge[:]),
		"origin":    origin,
	})
	if err != nil {
		t.Fatal(err)
	}
	cdHash := sha256.Sum256(cdRaw)
	signed := append(append([]byte(nil), authData...), cdHash[:]...)
	digest := sha256.Sum256(signed)
	sigBytes, err := ecdsa.SignASN1(rand.Reader, priv, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	return signedcmd.Signature{
		KeyID:             keyID,
		AuthenticatorData: base64.RawURLEncoding.EncodeToString(authData),
		ClientDataJSON:    base64.RawURLEncoding.EncodeToString(cdRaw),
		Signature:         base64.RawURLEncoding.EncodeToString(sigBytes),
	}
}

func TestB017EndToEndSignedFirewallAndAttackRejections(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 7, 11, 0, 0, 0, time.UTC)

	ownerPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	roguePriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ownerSPKI, err := x509.MarshalPKIXPublicKey(&ownerPriv.PublicKey)
	if err != nil {
		t.Fatal(err)
	}

	const (
		instID   = "22222222-2222-4222-8222-222222222222"
		clientID = "33333333-3333-4333-8333-333333333333"
		deviceID = "44444444-4444-4444-8444-444444444444"
		otherDev = "44444444-4444-4444-8444-444444444499"
		origin   = "https://console.example.co.nz"
		rpID     = "console.example.co.nz"
	)

	srvStore := api.NewMemStore()
	rootAuth := signedcmd.RootAuthenticator{
		KeyID:         "owner-passkey-1",
		AdminID:       "owner-1",
		Algorithm:     "ES256",
		PublicKeySPKI: base64.RawURLEncoding.EncodeToString(ownerSPKI),
	}
	if err := srvStore.RegisterRootAuthenticator(ctx, rootAuth); err != nil {
		t.Fatal(err)
	}

	trust := signedcmd.TrustStore{
		InstallationID: instID,
		Roots:          []signedcmd.RootAuthenticator{rootAuth},
		WebAuthn:       signedcmd.WebAuthnPolicy{AllowedOrigins: []string{origin}},
	}
	devCtx := signedcmd.DeviceContext{DeviceID: deviceID, ClientID: clientID}
	agentStore, err := signedcmd.OpenStateStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := agentStore.UpdateLastTrustedUTC(now); err != nil {
		t.Fatal(err)
	}
	if err := agentStore.UpdateCRL(0, nil, nil, now); err != nil {
		t.Fatal(err)
	}

	// 1. Valid passkey-signed firewall.enable command passes through server store -> agent Verify -> execute once -> audit.
	env := signedcmd.Envelope{
		V: 1, CommandID: "11111111-1111-4111-8111-111111111101",
		InstallationID: instID, ClientID: clientID, Targets: []string{deviceID},
		Action: signedcmd.ActionFirewallEnable, Params: json.RawMessage(`{}`),
		IssuedAt: now.Format(time.RFC3339), NotBefore: now.Format(time.RFC3339),
		ExpiresAt: now.Add(10 * time.Minute).Format(time.RFC3339),
		Nonce:     "abcdef0123456789abcdef0123456789",
	}
	if _, err := srvStore.CreateSignedCommand(ctx, api.SignedCommandRecord{
		CommandID: env.CommandID, ClientID: clientID, Action: env.Action, Targets: env.Targets,
		Envelope: env, RequiredSignatures: 1, CreatedAt: now, ExpiresAt: now.Add(10 * time.Minute),
	}); err != nil {
		t.Fatal(err)
	}
	ch, err := env.SigningChallenge()
	if err != nil {
		t.Fatal(err)
	}
	sig := makeE2EAssertion(t, "owner-passkey-1", ownerPriv, rpID, origin, ch, 1)
	if _, err := srvStore.AddCommandSignature(ctx, clientID, env.CommandID, sig); err != nil {
		t.Fatal(err)
	}

	pending, err := srvStore.ListPendingDeviceCommands(ctx, clientID, deviceID, now.Add(time.Minute))
	if err != nil || len(pending) != 1 {
		t.Fatalf("ListPendingDeviceCommands = (%+v, %v)", pending, err)
	}
	vc, alert, err := signedcmd.Verify(pending[0], devCtx, trust, agentStore, now.Add(time.Minute))
	if err != nil || alert != nil || vc == nil {
		t.Fatalf("expected valid firewall.enable to verify: vc=%v alert=%+v err=%v", vc, alert, err)
	}
	if err := agentStore.RecordExecuted(vc.Envelope.CommandID, vc.ExpiresAt, now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if err := srvStore.RecordCommandResult(ctx, api.CommandResultRecord{
		CommandID: env.CommandID, ClientID: clientID, DeviceID: deviceID, Status: "executed", Detail: "firewall on",
	}); err != nil {
		t.Fatal(err)
	}
	got, err := srvStore.GetSignedCommand(ctx, clientID, env.CommandID)
	if err != nil || got.Status != api.CommandStatusCompleted {
		t.Fatalf("expected completed command, got (%+v, %v)", got, err)
	}

	// 2. Attack rejections: replay, forged key, wrong origin, wrong target, expired.
	t.Run("replay rejected", func(t *testing.T) {
		if _, alert, err := signedcmd.Verify(pending[0], devCtx, trust, agentStore, now.Add(2*time.Minute)); err == nil || alert == nil || alert.Stage != "replay" {
			t.Fatalf("want replay tamper alert, got alert=%+v err=%v", alert, err)
		}
	})

	t.Run("forged key rejected", func(t *testing.T) {
		e := env
		e.CommandID = "11111111-1111-4111-8111-111111111102"
		c, _ := e.SigningChallenge()
		e.Signatures = []signedcmd.Signature{makeE2EAssertion(t, "rogue", roguePriv, rpID, origin, c, 1)}
		if _, alert, err := signedcmd.Verify(e, devCtx, trust, agentStore, now.Add(time.Minute)); err == nil || alert == nil || alert.Stage != "signature" {
			t.Fatalf("want signature tamper alert, got alert=%+v err=%v", alert, err)
		}
	})

	t.Run("wrong origin rejected", func(t *testing.T) {
		e := env
		e.CommandID = "11111111-1111-4111-8111-111111111103"
		c, _ := e.SigningChallenge()
		e.Signatures = []signedcmd.Signature{makeE2EAssertion(t, "owner-passkey-1", ownerPriv, rpID, "https://phishing.example.com", c, 2)}
		if _, alert, err := signedcmd.Verify(e, devCtx, trust, agentStore, now.Add(time.Minute)); err == nil || alert == nil || alert.Stage != "signature" {
			t.Fatalf("want wrong-origin signature tamper alert, got alert=%+v err=%v", alert, err)
		}
	})

	t.Run("wrong target rejected", func(t *testing.T) {
		e := env
		e.CommandID = "11111111-1111-4111-8111-111111111104"
		e.Targets = []string{otherDev}
		c, _ := e.SigningChallenge()
		e.Signatures = []signedcmd.Signature{makeE2EAssertion(t, "owner-passkey-1", ownerPriv, rpID, origin, c, 2)}
		if _, alert, err := signedcmd.Verify(e, devCtx, trust, agentStore, now.Add(time.Minute)); err == nil || alert == nil || alert.Stage != "target" {
			t.Fatalf("want target tamper alert, got alert=%+v err=%v", alert, err)
		}
	})

	t.Run("expired rejected", func(t *testing.T) {
		e := env
		e.CommandID = "11111111-1111-4111-8111-111111111105"
		c, _ := e.SigningChallenge()
		e.Signatures = []signedcmd.Signature{makeE2EAssertion(t, "owner-passkey-1", ownerPriv, rpID, origin, c, 2)}
		if _, alert, err := signedcmd.Verify(e, devCtx, trust, agentStore, now.Add(20*time.Minute)); err == nil || alert == nil || alert.Stage != "clock" {
			t.Fatalf("want clock tamper alert, got alert=%+v err=%v", alert, err)
		}
	})
}
