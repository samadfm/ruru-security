// SPDX-License-Identifier: AGPL-3.0-only
package api

import (
	"context"
	"encoding/base64"
	"errors"
	"testing"
	"time"

	"github.com/ruru-security/ruru/internal/signedcmd"
)

const reviewClientID = "11111111-1111-4111-8111-111111111111"
const reviewDeviceID = "44444444-4444-4444-8444-444444444441"

func reviewDelayedRecord(now time.Time) SignedCommandRecord {
	env := policyTestEnv(signedcmd.ActionScriptRun, 1, now)
	env.CommandID = "22222222-2222-4222-8222-222222222222"
	env.Targets = []string{reviewDeviceID}
	env.NotBefore = now.Add(15 * time.Minute).Format(time.RFC3339)
	env.ExpiresAt = now.Add(25 * time.Minute).Format(time.RFC3339)
	return SignedCommandRecord{
		CommandID: env.CommandID, ClientID: reviewClientID, Action: env.Action, Targets: env.Targets,
		Envelope: env, RequiredSignatures: 1, CreatedAt: now,
		ExpiresAt: now.Add(10 * time.Minute),
	}
}

func TestDelayedCommandStoredExpiryFollowsEnvelopeAndIsHeldUntilNotBefore(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 24, 9, 0, 0, 0, time.UTC)
	mem := NewMemStore()
	rec := reviewDelayedRecord(now)
	rec.Envelope.Signatures = []signedcmd.Signature{{KeyID: "k1"}}
	got, err := mem.CreateSignedCommand(ctx, rec)
	if err != nil {
		t.Fatal(err)
	}
	if want := now.Add(25 * time.Minute); !got.ExpiresAt.Equal(want) {
		t.Fatalf("stored expiry %s, want %s (envelope expiry)", got.ExpiresAt, want)
	}
	early, _ := mem.ListPendingDeviceCommands(ctx, reviewClientID, reviewDeviceID, now.Add(5*time.Minute))
	if len(early) != 0 {
		t.Fatalf("delayed command was served %d times before not_before", len(early))
	}
	due, _ := mem.ListPendingDeviceCommands(ctx, reviewClientID, reviewDeviceID, now.Add(16*time.Minute))
	if len(due) != 1 {
		t.Fatalf("delayed command not served after not_before, got %d", len(due))
	}
}

func TestCancelOnlyWorksBeforeCompletion(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 24, 9, 0, 0, 0, time.UTC)
	mem := NewMemStore()
	rec := reviewDelayedRecord(now)
	rec.Envelope.Signatures = []signedcmd.Signature{{KeyID: "k1"}}
	if _, err := mem.CreateSignedCommand(ctx, rec); err != nil {
		t.Fatal(err)
	}
	if _, err := mem.CancelSignedCommand(ctx, reviewClientID, rec.CommandID); err != nil {
		t.Fatalf("cancel of a ready command failed: %v", err)
	}
	if _, err := mem.CancelSignedCommand(ctx, reviewClientID, rec.CommandID); !errors.Is(err, ErrInvalidTransition) {
		t.Fatalf("second cancel err = %v, want ErrInvalidTransition", err)
	}
	pend, _ := mem.ListPendingDeviceCommands(ctx, reviewClientID, reviewDeviceID, now.Add(16*time.Minute))
	if len(pend) != 0 {
		t.Fatalf("cancelled command still served")
	}
}

func TestRootAuthenticatorKeyIDCannotBeOverwritten(t *testing.T) {
	ctx := context.Background()
	mem := NewMemStore()
	if err := mem.RegisterRootAuthenticator(ctx, signedcmd.RootAuthenticator{KeyID: "k1", AdminID: "a1", PublicKeySPKI: "AAA"}); err != nil {
		t.Fatal(err)
	}
	if err := mem.RegisterRootAuthenticator(ctx, signedcmd.RootAuthenticator{KeyID: "k1", AdminID: "a1", PublicKeySPKI: "AAA"}); err != nil {
		t.Fatalf("identical re registration should be allowed: %v", err)
	}
	if err := mem.RegisterRootAuthenticator(ctx, signedcmd.RootAuthenticator{KeyID: "k1", AdminID: "a2", PublicKeySPKI: "BBB"}); !errors.Is(err, ErrInvalidTransition) {
		t.Fatalf("overwrite err = %v, want ErrInvalidTransition", err)
	}
}

func TestListShowsChallengeOnlyForCommandsWaitingForSignatures(t *testing.T) {
	now := time.Date(2026, 12, 24, 9, 0, 0, 0, time.UTC)
	waiting := reviewDelayedRecord(now)
	waiting.Status = CommandStatusPendingSignatures
	done := reviewDelayedRecord(now)
	done.Status = CommandStatusReady
	out := commandsWithChallenge([]SignedCommandRecord{waiting, done})
	if len(out) != 2 {
		t.Fatalf("got %d entries, want 2", len(out))
	}
	want, err := waiting.Envelope.SigningChallenge()
	if err != nil {
		t.Fatal(err)
	}
	if got := out[0]["challenge_b64url"]; got != base64.RawURLEncoding.EncodeToString(want[:]) {
		t.Fatalf("challenge = %v", got)
	}
	if _, has := out[1]["challenge_b64url"]; has {
		t.Fatal("a command that is no longer waiting must not carry a challenge")
	}
}

// pollTimeFor returns a moment at which a signed command is due: after its protected delay if it has one.
func pollTimeFor(env signedcmd.Envelope, fallback time.Time) time.Time {
	if nb, err := time.Parse(time.RFC3339, env.NotBefore); err == nil {
		return nb.Add(time.Second)
	}
	return fallback
}

func pollTimeForCommand(cmds []SignedCommandRecord, id string, fallback time.Time) time.Time {
	for _, c := range cmds {
		if c.CommandID == id {
			return pollTimeFor(c.Envelope, fallback)
		}
	}
	return fallback
}
