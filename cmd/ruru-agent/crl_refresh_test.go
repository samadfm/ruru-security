// SPDX-License-Identifier: AGPL-3.0-only

//go:build windows

package main

import (
	"context"
	"testing"
	"time"

	"github.com/ruru-security/ruru/internal/agent/actions"
	"github.com/ruru-security/ruru/internal/agent/report"
	"github.com/ruru-security/ruru/internal/agent/state"
	"github.com/ruru-security/ruru/internal/signedcmd"
)

// The server reports the same revocation list version on every check in. The
// agent must renew the freshness time then, or the seven day window runs out
// and every signed command is refused.
func TestCheckInRenewsRevocationListFreshness(t *testing.T) {
	now := time.Date(2026, 12, 30, 5, 0, 0, 0, time.UTC)
	dir := t.TempDir()
	store, err := signedcmd.OpenStateStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	old := now.Add(-10 * 24 * time.Hour)
	if err := store.UpdateCRL(3, []string{"k1"}, []string{"d1"}, old); err != nil {
		t.Fatal(err)
	}
	id := &state.Identity{
		DeviceID:       "44444444-4444-4444-8444-444444444444",
		TenantID:       "33333333-3333-4333-8333-333333333333",
		InstallationID: "22222222-2222-4222-8222-222222222222",
	}
	pol := report.Policy{ServerUTC: now.Format(time.RFC3339), CRLVersion: 3}
	if _, err := processSignedCommands(context.Background(), pol, id, dir, &stubCmdClient{}, actions.FirewallExecutor{}, now, nil); err != nil {
		t.Fatal(err)
	}
	reopened, err := signedcmd.OpenStateStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	snap := reopened.Snapshot()
	if !snap.CRLFetchedAt.Equal(now) {
		t.Fatalf("CRLFetchedAt = %v, want %v", snap.CRLFetchedAt, now)
	}
	if err := signedcmd.CheckCRLFreshness(snap.CRLFetchedAt, now); err != nil {
		t.Fatalf("freshness still failing: %v", err)
	}
	if snap.CRLVersion != 3 || len(snap.RevokedKeyIDs) != 1 || snap.RevokedKeyIDs[0] != "k1" || len(snap.RevokedDelegationIDs) != 1 {
		t.Fatalf("revocation lists were not kept: %+v", snap)
	}
}

// A server that reports an older list than the one we hold must not renew
// freshness (possible rollback).
func TestCheckInDoesNotRenewFreshnessOnOlderListVersion(t *testing.T) {
	now := time.Date(2026, 12, 30, 5, 0, 0, 0, time.UTC)
	dir := t.TempDir()
	store, err := signedcmd.OpenStateStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	old := now.Add(-10 * 24 * time.Hour)
	if err := store.UpdateCRL(5, nil, nil, old); err != nil {
		t.Fatal(err)
	}
	id := &state.Identity{
		DeviceID:       "44444444-4444-4444-8444-444444444444",
		TenantID:       "33333333-3333-4333-8333-333333333333",
		InstallationID: "22222222-2222-4222-8222-222222222222",
	}
	pol := report.Policy{ServerUTC: now.Format(time.RFC3339), CRLVersion: 4}
	if _, err := processSignedCommands(context.Background(), pol, id, dir, &stubCmdClient{}, actions.FirewallExecutor{}, now, nil); err != nil {
		t.Fatal(err)
	}
	reopened, err := signedcmd.OpenStateStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	if got := reopened.Snapshot().CRLFetchedAt; !got.Equal(old) {
		t.Fatalf("CRLFetchedAt changed to %v, want %v", got, old)
	}
}

func crlTestEnv() (*state.Identity, signedcmd.Envelope) {
	id := &state.Identity{
		DeviceID:       "44444444-4444-4444-8444-444444444444",
		TenantID:       "33333333-3333-4333-8333-333333333333",
		InstallationID: "22222222-2222-4222-8222-222222222222",
		RootAuthenticators: []signedcmd.RootAuthenticator{{
			KeyID: "root-1", AdminID: "owner-1", Algorithm: "ES256", PublicKeySPKI: "AAAA",
		}},
	}
	return id, signedcmd.Envelope{CommandID: "11111111-1111-4111-8111-111111111111"}
}

// The server announces a newer list but the agent cannot get a valid one:
// every pending command is refused and freshness is not renewed.
func TestNewerListThatCannotBeFetchedRefusesCommands(t *testing.T) {
	now := time.Date(2026, 12, 30, 5, 0, 0, 0, time.UTC)
	dir := t.TempDir()
	store, err := signedcmd.OpenStateStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	recent := now.Add(-time.Hour)
	if err := store.UpdateCRL(3, nil, nil, recent); err != nil {
		t.Fatal(err)
	}
	id, env := crlTestEnv()
	cli := &stubCmdClient{}
	pol := report.Policy{ServerUTC: now.Format(time.RFC3339), CRLVersion: 4, PendingCommands: []signedcmd.Envelope{env}}
	if _, err := processSignedCommands(context.Background(), pol, id, dir, cli, actions.FirewallExecutor{}, now, nil); err != nil {
		t.Fatal(err)
	}
	got := cli.results[env.CommandID]
	if got.Status != "refused" || got.TamperStage != "crl" {
		t.Fatalf("result = %+v, want refused at stage crl", got)
	}
	reopened, _ := signedcmd.OpenStateStore(dir)
	if !reopened.Snapshot().CRLFetchedAt.Equal(recent) {
		t.Fatal("freshness was renewed although the newer list could not be verified")
	}
}

// The server reports an older list than the one held: rollback, refuse.
func TestOlderListFromServerRefusesCommands(t *testing.T) {
	now := time.Date(2026, 12, 30, 5, 0, 0, 0, time.UTC)
	dir := t.TempDir()
	store, err := signedcmd.OpenStateStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.UpdateCRL(5, nil, nil, now.Add(-time.Hour)); err != nil {
		t.Fatal(err)
	}
	id, env := crlTestEnv()
	cli := &stubCmdClient{}
	pol := report.Policy{ServerUTC: now.Format(time.RFC3339), CRLVersion: 4, PendingCommands: []signedcmd.Envelope{env}}
	if _, err := processSignedCommands(context.Background(), pol, id, dir, cli, actions.FirewallExecutor{}, now, nil); err != nil {
		t.Fatal(err)
	}
	if got := cli.results[env.CommandID]; got.Status != "refused" || got.TamperStage != "crl" {
		t.Fatalf("result = %+v, want refused at stage crl", got)
	}
}

// A missing or garbage server time must not renew freshness.
func TestBadServerTimeDoesNotRenewFreshness(t *testing.T) {
	now := time.Date(2026, 12, 30, 5, 0, 0, 0, time.UTC)
	for _, serverUTC := range []string{"", "not-a-timestamp", "2020-01-01T00:00:00Z"} {
		dir := t.TempDir()
		store, err := signedcmd.OpenStateStore(dir)
		if err != nil {
			t.Fatal(err)
		}
		old := now.Add(-10 * 24 * time.Hour)
		if err := store.UpdateCRL(3, nil, nil, old); err != nil {
			t.Fatal(err)
		}
		if err := store.UpdateLastTrustedUTC(now.Add(-time.Minute)); err != nil {
			t.Fatal(err)
		}
		id, _ := crlTestEnv()
		pol := report.Policy{ServerUTC: serverUTC, CRLVersion: 3}
		if _, err := processSignedCommands(context.Background(), pol, id, dir, &stubCmdClient{}, actions.FirewallExecutor{}, now, nil); err != nil {
			t.Fatal(err)
		}
		reopened, _ := signedcmd.OpenStateStore(dir)
		if got := reopened.Snapshot().CRLFetchedAt; !got.Equal(old) {
			t.Fatalf("server time %q renewed freshness to %v", serverUTC, got)
		}
	}
}
