// SPDX-License-Identifier: AGPL-3.0-only
package main

import (
	"context"
	"testing"
	"time"

	"github.com/ruru-security/ruru/internal/agent/report"
	"github.com/ruru-security/ruru/internal/ipc"
	"github.com/ruru-security/ruru/internal/signedcmd"
)

type fakeTrustClient struct {
	fakeOwnerKeyClient
	trust report.OwnerKeyTrust
}

func (f *fakeTrustClient) ApproveOwnerKeyTrust(_ context.Context, _ string) (report.OwnerKeyTrust, error) {
	f.approveCalls++
	return f.trust, f.err
}

func newRepairApprover(t *testing.T, pinned []signedcmd.RootAuthenticator, released report.OwnerKeyTrust) (*ownerKeyApprover, *fakeTrustClient) {
	t.Helper()
	now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	id := makeValidTestIdentity(t, now, pinned)
	cli := &fakeTrustClient{trust: released}
	a := newOwnerKeyApprover(id, t.TempDir(), cli, nil, func() time.Time { return now })
	a.pending = &ipc.OwnerKeyApprovalPending{RequestID: "33333333-3333-4333-8333-333333333333"}
	return a, cli
}

// An agent enrolled before installation IDs existed has roots but no
// installation ID or origins. The approval fills exactly those two and keeps the roots.
func TestOwnerKeyApproveRepairsMissingInstallationID(t *testing.T) {
	root := makeTestRootAuth(t, "key-1", "admin-1")
	a, _ := newRepairApprover(t, []signedcmd.RootAuthenticator{root}, report.OwnerKeyTrust{
		RootAuthenticators: []signedcmd.RootAuthenticator{root},
		InstallationID:     "44444444-4444-4444-8444-444444444444",
		AllowedOrigins:     []string{"https://localhost:8443"},
	})
	ack, ipcErr := a.ApproveOwnerKey("33333333-3333-4333-8333-333333333333")
	if ipcErr != nil || !ack.Approved {
		t.Fatalf("repair failed: %+v %+v", ack, ipcErr)
	}
	if a.id.InstallationID != "44444444-4444-4444-8444-444444444444" {
		t.Fatalf("installation id not pinned: %q", a.id.InstallationID)
	}
	if len(a.id.AllowedOrigins) != 1 || a.id.AllowedOrigins[0] != "https://localhost:8443" {
		t.Fatalf("origins not pinned: %v", a.id.AllowedOrigins)
	}
	if len(a.id.RootAuthenticators) != 1 || a.id.RootAuthenticators[0].KeyID != "key-1" {
		t.Fatalf("roots changed: %v", a.id.RootAuthenticators)
	}
}

// The repair must never swap in different owner roots.
func TestOwnerKeyApproveRepairRefusesDifferentRoots(t *testing.T) {
	pinned := makeTestRootAuth(t, "key-1", "admin-1")
	other := makeTestRootAuth(t, "key-2", "admin-2")
	a, _ := newRepairApprover(t, []signedcmd.RootAuthenticator{pinned}, report.OwnerKeyTrust{
		RootAuthenticators: []signedcmd.RootAuthenticator{other},
		InstallationID:     "44444444-4444-4444-8444-444444444444",
		AllowedOrigins:     []string{"https://localhost:8443"},
	})
	if _, ipcErr := a.ApproveOwnerKey("33333333-3333-4333-8333-333333333333"); ipcErr == nil || ipcErr.Code != ipc.ErrAccess {
		t.Fatalf("expected access refusal, got %+v", ipcErr)
	}
	if a.id.InstallationID != "" || len(a.id.AllowedOrigins) != 0 || a.id.RootAuthenticators[0].KeyID != "key-1" {
		t.Fatalf("identity changed on refusal: %+v", a.id)
	}
}

func TestOwnerKeyApproveRepairRefusesBadInstallationIDAndOrigins(t *testing.T) {
	root := makeTestRootAuth(t, "key-1", "admin-1")
	for name, trust := range map[string]report.OwnerKeyTrust{
		"not a uuid": {RootAuthenticators: []signedcmd.RootAuthenticator{root}, InstallationID: "nope", AllowedOrigins: []string{"https://localhost:8443"}},
		"no origins": {RootAuthenticators: []signedcmd.RootAuthenticator{root}, InstallationID: "44444444-4444-4444-8444-444444444444"},
		"path origin": {RootAuthenticators: []signedcmd.RootAuthenticator{root}, InstallationID: "44444444-4444-4444-8444-444444444444",
			AllowedOrigins: []string{"https://localhost:8443/admin"}},
		"ftp origin": {RootAuthenticators: []signedcmd.RootAuthenticator{root}, InstallationID: "44444444-4444-4444-8444-444444444444",
			AllowedOrigins: []string{"ftp://localhost"}},
	} {
		a, _ := newRepairApprover(t, []signedcmd.RootAuthenticator{root}, trust)
		if _, ipcErr := a.ApproveOwnerKey("33333333-3333-4333-8333-333333333333"); ipcErr == nil {
			t.Fatalf("%s: expected refusal", name)
		}
		if a.id.InstallationID != "" || len(a.id.AllowedOrigins) != 0 {
			t.Fatalf("%s: identity changed on refusal", name)
		}
	}
}

// Once everything is pinned, nothing can be replaced.
func TestOwnerKeyApproveRefusesWhenTrustComplete(t *testing.T) {
	root := makeTestRootAuth(t, "key-1", "admin-1")
	a, cli := newRepairApprover(t, []signedcmd.RootAuthenticator{root}, report.OwnerKeyTrust{
		RootAuthenticators: []signedcmd.RootAuthenticator{root},
		InstallationID:     "55555555-5555-4555-8555-555555555555",
		AllowedOrigins:     []string{"https://evil.example"},
	})
	a.id.InstallationID = "44444444-4444-4444-8444-444444444444"
	a.id.AllowedOrigins = []string{"https://localhost:8443"}
	if _, ipcErr := a.ApproveOwnerKey("33333333-3333-4333-8333-333333333333"); ipcErr == nil || ipcErr.Code != ipc.ErrAccess {
		t.Fatalf("expected access refusal, got %+v", ipcErr)
	}
	if cli.approveCalls != 0 || a.id.InstallationID != "44444444-4444-4444-8444-444444444444" {
		t.Fatalf("complete trust was touched")
	}
}
