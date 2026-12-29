// SPDX-License-Identifier: AGPL-3.0-only
package api

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/ruru-security/ruru/internal/signedcmd"
)

func policyTestEnv(action string, targets int, now time.Time) signedcmd.Envelope {
	ts := make([]string, targets)
	for i := range ts {
		ts[i] = "44444444-4444-4444-8444-44444444444" + string(rune('0'+i%10))
	}
	return signedcmd.Envelope{
		Action:    action,
		Targets:   ts,
		IssuedAt:  now.Format(time.RFC3339),
		NotBefore: now.Format(time.RFC3339),
		ExpiresAt: now.Add(10 * time.Minute).Format(time.RFC3339),
	}
}

func TestApplySignaturePolicyByAdminCount(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 24, 9, 0, 0, 0, time.UTC)
	mem := NewMemStore()
	s := &Server{deps: Dependencies{Store: mem}}

	// No admin keys pinned yet: fail closed, nothing can complete.
	env := policyTestEnv(signedcmd.ActionScriptRun, 1, now)
	sigs, err := s.applySignaturePolicy(ctx, &env, signedcmd.DeviceContext{})
	if err != nil || sigs != 2 {
		t.Fatalf("no admins: sigs=%d err=%v, want 2", sigs, err)
	}

	// One admin without a working email alert: the delay would be unsafe, so the command is refused.
	_ = mem.RegisterRootAuthenticator(ctx, signedcmd.RootAuthenticator{KeyID: "k1", AdminID: "a1"})
	env = policyTestEnv(signedcmd.ActionScriptRun, 1, now)
	if _, err := s.applySignaturePolicy(ctx, &env, signedcmd.DeviceContext{}); !errors.Is(err, errDelayAlertUnavailable) {
		t.Fatalf("single admin without mail: err=%v, want errDelayAlertUnavailable", err)
	}

	// One admin with email set up: ad hoc script needs 1 signature and a signed 15 minute delay.
	if _, err := mem.SaveSMTPSettings(ctx, SMTPSettings{Host: "mail.example.test", Port: 587, FromAddress: "ruru@example.test"}); err != nil {
		t.Fatal(err)
	}
	env = policyTestEnv(signedcmd.ActionScriptRun, 1, now)
	sigs, err = s.applySignaturePolicy(ctx, &env, signedcmd.DeviceContext{})
	if err != nil || sigs != 1 {
		t.Fatalf("single admin script: sigs=%d err=%v, want 1", sigs, err)
	}
	_, notBefore, expires, _ := env.ParseEnvelopeTimestamps()
	if notBefore.Sub(now) != signedcmd.SingleAdminDelay {
		t.Fatalf("not_before moved by %s, want %s", notBefore.Sub(now), signedcmd.SingleAdminDelay)
	}
	if expires.Sub(notBefore) != 10*time.Minute {
		t.Fatalf("run window changed to %s, want 10m", expires.Sub(notBefore))
	}
	if err := signedcmd.ValidateEnvelope(withNonce(env)); err != nil {
		t.Fatalf("delayed envelope must stay valid: %v", err)
	}

	// One admin, plain install: instant.
	env = policyTestEnv(signedcmd.ActionSoftwareInstall, 1, now)
	sigs, _ = s.applySignaturePolicy(ctx, &env, signedcmd.DeviceContext{})
	if sigs != 1 || env.NotBefore != now.Format(time.RFC3339) {
		t.Fatalf("single admin install: sigs=%d not_before=%s", sigs, env.NotBefore)
	}

	// Second admin joins: ad hoc script now needs 2 and no delay.
	_ = mem.RegisterRootAuthenticator(ctx, signedcmd.RootAuthenticator{KeyID: "k2", AdminID: "a2"})
	env = policyTestEnv(signedcmd.ActionScriptRun, 1, now)
	sigs, _ = s.applySignaturePolicy(ctx, &env, signedcmd.DeviceContext{})
	if sigs != 2 || env.NotBefore != now.Format(time.RFC3339) {
		t.Fatalf("multi admin script: sigs=%d not_before=%s, want 2 and no delay", sigs, env.NotBefore)
	}
}

func withNonce(e signedcmd.Envelope) signedcmd.Envelope {
	e.V = 1
	e.CommandID = "11111111-1111-4111-8111-111111111111"
	e.InstallationID = "22222222-2222-4222-8222-222222222222"
	e.ClientID = "33333333-3333-4333-8333-333333333333"
	e.Action = signedcmd.ActionFirewallEnable
	e.Params = []byte(`{"profiles":["domain"]}`)
	e.Nonce = "0123456789abcdef0123456789abcdef"
	e.Targets = []string{"44444444-4444-4444-8444-444444444444"}
	return e
}

func TestApplySignaturePolicyDetectsServerByOSName(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 24, 9, 0, 0, 0, time.UTC)
	mem := NewMemStore()
	client, err := mem.CreateClient(ctx, Client{ID: "srv-client", Name: "Server Client"})
	if err != nil {
		t.Fatal(err)
	}
	_ = mem.RegisterRootAuthenticator(ctx, signedcmd.RootAuthenticator{KeyID: "k1", AdminID: "a1"})
	_ = mem.RegisterRootAuthenticator(ctx, signedcmd.RootAuthenticator{KeyID: "k2", AdminID: "a2"})
	s := &Server{deps: Dependencies{Store: mem}}
	ws := "44444444-4444-4444-8444-444444444440"
	srv := "44444444-4444-4444-8444-444444444441"
	_ = mem.UpsertDevice(ctx, Device{ID: ws, TenantID: client.ID, Hostname: "pc1", OSName: "Windows 11 Pro"})
	_ = mem.UpsertDevice(ctx, Device{ID: srv, TenantID: client.ID, Hostname: "dc1", OSName: "Windows Server 2022"})

	// Software upgrade on a workstation with 2 admins needs 1 signature, on a server it needs 2.
	env := policyTestEnv(signedcmd.ActionSoftwareUpgrade, 1, now)
	env.ClientID = client.ID
	env.Targets = []string{ws}
	if sigs, err := s.applySignaturePolicy(ctx, &env, signedcmd.DeviceContext{ClientID: client.ID}); err != nil || sigs != 1 {
		t.Fatalf("workstation: sigs=%d err=%v, want 1", sigs, err)
	}
	env = policyTestEnv(signedcmd.ActionSoftwareUpgrade, 1, now)
	env.ClientID = client.ID
	env.Targets = []string{ws, srv}
	if sigs, err := s.applySignaturePolicy(ctx, &env, signedcmd.DeviceContext{ClientID: client.ID}); err != nil || sigs != 2 {
		t.Fatalf("one server among targets: sigs=%d err=%v, want 2", sigs, err)
	}
}

func TestDelayedSigningWindowClosesAfter5Minutes(t *testing.T) {
	issued := time.Date(2026, 12, 24, 10, 0, 0, 0, time.UTC)
	delayed := SignedCommandRecord{Envelope: signedcmd.Envelope{
		IssuedAt:  issued.Format(time.RFC3339),
		NotBefore: issued.Add(15 * time.Minute).Format(time.RFC3339),
		ExpiresAt: issued.Add(25 * time.Minute).Format(time.RFC3339),
	}}
	if delayedSigningWindowClosed(delayed, issued.Add(4*time.Minute)) {
		t.Fatal("window closed too early")
	}
	if !delayedSigningWindowClosed(delayed, issued.Add(6*time.Minute)) {
		t.Fatal("a delayed command could still be signed after 6 minutes")
	}
	plain := SignedCommandRecord{Envelope: signedcmd.Envelope{
		IssuedAt:  issued.Format(time.RFC3339),
		NotBefore: issued.Format(time.RFC3339),
		ExpiresAt: issued.Add(10 * time.Minute).Format(time.RFC3339),
	}}
	if delayedSigningWindowClosed(plain, issued.Add(9*time.Minute)) {
		t.Fatal("a command without a delay must keep its normal signing time")
	}
}
