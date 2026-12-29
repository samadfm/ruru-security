// SPDX-License-Identifier: AGPL-3.0-only
package api

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ruru-security/ruru/internal/signedcmd"
)

func TestSignedCommandsStoreLifecycleAndMigrationRLS(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)
	st := NewMemStore()

	const (
		clientID = "33333333-3333-4333-8333-333333333333"
		deviceID = "44444444-4444-4444-8444-444444444444"
		cmdID    = "11111111-1111-4111-8111-111111111111"
	)

	// 1. Root authenticators & delegations.
	if err := st.RegisterRootAuthenticator(ctx, signedcmd.RootAuthenticator{
		KeyID: "root-1", AdminID: "owner-1", Algorithm: "ES256", PublicKeySPKI: "spki-1",
	}); err != nil {
		t.Fatal(err)
	}
	roots, err := st.ListRootAuthenticators(ctx)
	if err != nil || len(roots) != 1 || roots[0].KeyID != "root-1" {
		t.Fatalf("ListRootAuthenticators = (%+v, %v)", roots, err)
	}

	if err := st.SaveCommandDelegation(ctx, signedcmd.DelegationRecord{
		V: 1, DelegationID: "55555555-5555-4555-8555-555555555555", KeyID: "adm-1",
	}); err != nil {
		t.Fatal(err)
	}
	dels, err := st.ListCommandDelegations(ctx)
	if err != nil || len(dels) != 1 {
		t.Fatalf("ListCommandDelegations = (%+v, %v)", dels, err)
	}

	// 2. Create 2-signature command -> pending_signatures -> add sigs -> ready -> device pending -> result -> completed.
	env := signedcmd.Envelope{
		V: 1, CommandID: cmdID, ClientID: clientID, Targets: []string{deviceID},
		Action: signedcmd.ActionFirewallEnable, Params: json.RawMessage(`{}`),
		IssuedAt: now.Format(time.RFC3339), NotBefore: now.Format(time.RFC3339),
		ExpiresAt: now.Add(10 * time.Minute).Format(time.RFC3339),
		Nonce:     "0123456789abcdef0123456789abcdef",
	}
	rec, err := st.CreateSignedCommand(ctx, SignedCommandRecord{
		CommandID: cmdID, ClientID: clientID, Action: env.Action, Targets: env.Targets,
		Envelope: env, RequiredSignatures: 2, CreatedAt: now, ExpiresAt: now.Add(10 * time.Minute),
	})
	if err != nil || rec.Status != CommandStatusPendingSignatures {
		t.Fatalf("CreateSignedCommand = (%+v, %v)", rec, err)
	}
	// Not delivered to device while pending signatures.
	pending, _ := st.ListPendingDeviceCommands(ctx, clientID, deviceID, now.Add(time.Minute))
	if len(pending) != 0 {
		t.Fatalf("expected 0 pending commands before signatures complete, got %d", len(pending))
	}

	if _, err := st.AddCommandSignature(ctx, clientID, cmdID, signedcmd.Signature{KeyID: "root-1"}); err != nil {
		t.Fatal(err)
	}
	// Duplicate signer rejected.
	if _, err := st.AddCommandSignature(ctx, clientID, cmdID, signedcmd.Signature{KeyID: "root-1"}); err == nil {
		t.Fatal("expected duplicate key signature to fail")
	}
	rec, err = st.AddCommandSignature(ctx, clientID, cmdID, signedcmd.Signature{KeyID: "root-2"})
	if err != nil || rec.Status != CommandStatusReady {
		t.Fatalf("expected ready after 2nd signature, got (%+v, %v)", rec, err)
	}

	pending, err = st.ListPendingDeviceCommands(ctx, clientID, deviceID, now.Add(time.Minute))
	if err != nil || len(pending) != 1 || pending[0].CommandID != cmdID {
		t.Fatalf("ListPendingDeviceCommands = (%+v, %v)", pending, err)
	}

	if err := st.RecordCommandResult(ctx, CommandResultRecord{
		CommandID: cmdID, ClientID: clientID, DeviceID: deviceID, Status: "executed", Detail: "firewall enabled",
	}); err != nil {
		t.Fatal(err)
	}
	got, err := st.GetSignedCommand(ctx, clientID, cmdID)
	if err != nil || got.Status != CommandStatusCompleted || len(got.Results) != 1 {
		t.Fatalf("GetSignedCommand after result = (%+v, %v)", got, err)
	}
	pendingAfter, _ := st.ListPendingDeviceCommands(ctx, clientID, deviceID, now.Add(2*time.Minute))
	if len(pendingAfter) != 0 {
		t.Fatalf("expected 0 pending after completion, got %d", len(pendingAfter))
	}

	// 3. CRL publish & monotonic version check.
	if _, err := st.PublishCommandCRL(ctx, signedcmd.RevocationList{V: 1, CRLVersion: 1}, now); err != nil {
		t.Fatal(err)
	}
	if _, err := st.PublishCommandCRL(ctx, signedcmd.RevocationList{V: 1, CRLVersion: 1}, now); err == nil {
		t.Fatal("expected non-increasing CRL version to fail")
	}
	latest, err := st.GetLatestCommandCRL(ctx)
	if err != nil || latest == nil || latest.CRLVersion != 1 {
		t.Fatalf("GetLatestCommandCRL = (%+v, %v)", latest, err)
	}

	// 4. Migration 0013 enforces FORCE ROW LEVEL SECURITY on tenant tables.
	migPath := filepath.Join("..", "..", "..", "server", "migrations", "0013_b017_signed_commands.sql")
	raw, err := os.ReadFile(migPath)
	if err != nil {
		t.Fatal(err)
	}
	sql := string(raw)
	for _, want := range []string{
		"CREATE TABLE root_authenticators",
		"CREATE TABLE command_delegations",
		"CREATE TABLE signed_commands",
		"CREATE TABLE command_results",
		"CREATE TABLE command_revocations",
		"ALTER TABLE signed_commands FORCE ROW LEVEL SECURITY;",
		"ALTER TABLE command_results FORCE ROW LEVEL SECURITY;",
		"TO ruru_app;",
	} {
		if !strings.Contains(sql, want) {
			t.Errorf("0013 migration missing %q", want)
		}
	}
}

func TestAddCommandSignatureNeedsDistinctAdminsAndPendingStatus(t *testing.T) {
	ctx := context.Background()
	st := NewMemStore()
	const clientID = "55555555-5555-4555-8555-555555555555"
	const cmdID = "66666666-6666-4666-8666-666666666666"
	now := time.Now().UTC()
	env := signedcmd.Envelope{
		V: 1, CommandID: cmdID, ClientID: clientID, Targets: []string{"77777777-7777-4777-8777-777777777777"},
		Action: signedcmd.ActionFirewallEnable, Params: json.RawMessage(`{}`),
		IssuedAt: now.Format(time.RFC3339), NotBefore: now.Format(time.RFC3339),
		ExpiresAt: now.Add(10 * time.Minute).Format(time.RFC3339),
		Nonce:     "0123456789abcdef0123456789abcdef",
	}
	if _, err := st.CreateSignedCommand(ctx, SignedCommandRecord{
		CommandID: cmdID, ClientID: clientID, Action: env.Action, Targets: env.Targets,
		Envelope: env, RequiredSignatures: 2, CreatedAt: now, ExpiresAt: now.Add(10 * time.Minute),
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.AddCommandSignature(ctx, clientID, cmdID, signedcmd.Signature{KeyID: "k1", AdminID: "admin-a"}); err != nil {
		t.Fatal(err)
	}
	// The same admin with a second key must not count as a second signer.
	if _, err := st.AddCommandSignature(ctx, clientID, cmdID, signedcmd.Signature{KeyID: "k2", AdminID: "admin-a"}); err == nil {
		t.Fatal("the same admin signed twice")
	}
	rec, err := st.AddCommandSignature(ctx, clientID, cmdID, signedcmd.Signature{KeyID: "k3", AdminID: "admin-b"})
	if err != nil || rec.Status != CommandStatusReady {
		t.Fatalf("2 different admins = (%+v, %v)", rec, err)
	}
	// A command that is already ready takes no more signatures.
	if _, err := st.AddCommandSignature(ctx, clientID, cmdID, signedcmd.Signature{KeyID: "k4", AdminID: "admin-c"}); err == nil {
		t.Fatal("a ready command took another signature")
	}
}
