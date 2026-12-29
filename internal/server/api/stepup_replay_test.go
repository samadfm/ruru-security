// SPDX-License-Identifier: AGPL-3.0-only
package api

import (
	"context"
	"encoding/base64"
	"errors"
	"testing"
	"time"

	"github.com/ruru-security/ruru/internal/approval"
	"github.com/ruru-security/ruru/internal/server/auth"
	"github.com/ruru-security/ruru/internal/server/masterkey"
)

// TestStepUpProofCannotBeUsedTwice proves a step up proof is single use: the
// first verification succeeds and replaying the same proof is refused.
func TestStepUpProofCannotBeUsedTwice(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	now := time.Date(2026, 12, 2, 9, 0, 0, 0, time.UTC)
	rp := approval.RelyingParty{ID: "localhost", Origin: "https://localhost:9443"}

	mk, err := masterkey.Generate()
	if err != nil {
		t.Fatalf("masterkey.Generate: %v", err)
	}
	defer mk.Zero()

	store := auth.NewMemStore()
	svc, err := auth.NewService(auth.Config{
		RP:             rp,
		Store:          store,
		SealTOTP:       mk.Seal,
		OpenTOTP:       mk.Open,
		PasswordPepper: mk.DeriveSubkey("ruru-password-pepper-v1"),
		RecoveryPepper: mk.DeriveSubkey("ruru-recovery-pepper-v1"),
		Now:            func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}

	// Owner with one passkey.
	key := newAPITestKey(t, "stepup-replay-key")
	regID, regCh, err := svc.BeginPasskeyRegistration(ctx, "owner@replay.nz", "127.0.0.1:4000")
	if err != nil {
		t.Fatalf("BeginPasskeyRegistration: %v", err)
	}
	owner, _, err := svc.CreateOwner(ctx, regID, "owner@replay.nz", "Owner", "", key.register(t, base64.RawURLEncoding.EncodeToString(regCh), rp))
	if err != nil {
		t.Fatalf("CreateOwner: %v", err)
	}

	sessionID := "11111111-1111-1111-1111-111111111111"
	target := "{\"admin_id\":\"" + owner.ID + "\"}"

	suID, suCh, err := svc.BeginActionStepUp(ctx, owner.ID, sessionID, StepUpActionSetPassword, target)
	if err != nil {
		t.Fatalf("BeginActionStepUp: %v", err)
	}
	assertion := key.assert(t, base64.RawURLEncoding.EncodeToString(suCh), rp)

	// First use of the proof succeeds.
	if err := svc.VerifyActionStepUp(ctx, suID, owner.ID, sessionID, StepUpActionSetPassword, target, assertion); err != nil {
		t.Fatalf("first step-up verification failed: %v", err)
	}

	// Replaying the same proof MUST fail: stepUpID is single use.
	if err := svc.VerifyActionStepUp(ctx, suID, owner.ID, sessionID, StepUpActionSetPassword, target, assertion); !errors.Is(err, auth.ErrInvalidChallenge) {
		t.Fatalf("replayed step-up proof was accepted; expected %v, got %v", auth.ErrInvalidChallenge, err)
	}
}
