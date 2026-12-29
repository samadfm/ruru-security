// SPDX-License-Identifier: AGPL-3.0-only
package auth

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/ruru-security/ruru/internal/approval"
)

// TestStage26Item1InviteOIDCScopeAndExistingUserFreshAuth proves
// and (per-membership roles in admin_roles + OIDC subject pinning):
//   - Invites carry explicit scope ("msp" or "client" + client_id).
//   - Client-scoped OIDC provider cannot claim an MSP invite (nor another Client's invite).
//   - Existing user cannot merge a role without fresh authentication inside the accept request.
//   - Viewer on Client A invited as client_admin on Client B stays viewer on Client A!
//   - escalation_partner on Client A + viewer on Client B can isolate ONLY on Client A!
//   - No Client invite path can ever elevate installation-wide admins.role.
//   - Verified OIDC login of a DIFFERENT subject from the RIGHT provider CANNOT merge!
func TestStage26Item1InviteOIDCScopeAndExistingUserFreshAuth(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 2, 9, 0, 0, 0, time.UTC)
	rp := approval.RelyingParty{ID: "localhost", Origin: "https://localhost:9443"}
	store := NewMemStore()
	svc, err := NewService(Config{
		RP:    rp,
		Store: store,
		Now:   func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	ctx := context.Background()

	ownerKP := newTestPasskey(t, "owner-item1")
	regID, regCh, _ := svc.BeginPasskeyRegistration(ctx, "owner@ruru.nz", "127.0.0.1:4000")
	owner, _, err := svc.CreateOwner(ctx, regID, "owner@ruru.nz", "Owner", "", ownerKP.register(t, regCh, rp, 0x45))
	if err != nil {
		t.Fatalf("CreateOwner: %v", err)
	}

	clientA := "11111111-1111-4111-8111-111111111111"
	clientB := "22222222-2222-4222-8222-222222222222"

	// 1. MSP invite carries scope="msp"; Client OIDC provider MUST be rejected.
	mspTok, mspInv, err := svc.CreateInvite(ctx, owner.ID, "msp-oidc@ruru.nz", RoleMSPAdmin, nil)
	if err != nil {
		t.Fatalf("CreateInvite MSP: %v", err)
	}
	if mspInv.Scope != InviteScopeMSP || mspInv.ClientID != "" {
		t.Fatalf("MSP invite scope = (%q, %q), want (msp, '')", mspInv.Scope, mspInv.ClientID)
	}
	clientACB := NewVerifiedOIDCCallback("prov-a", "client", clientA, "https://idp-a.example.nz", "sub-evil")
	if _, err := svc.AcceptInviteWithOIDC(ctx, mspTok, "Evil Client IdP", clientACB); !errors.Is(err, ErrInviteScopeMismatch) {
		t.Fatalf("client provider claiming msp invite: got %v want ErrInviteScopeMismatch", err)
	}
	installCB := NewVerifiedOIDCCallback("prov-msp", "installation", "", "https://idp.ruru.nz", "sub-msp-1")
	if adm, err := svc.AcceptInviteWithOIDC(ctx, mspTok, "MSP Admin", installCB); err != nil || adm.Role != RoleMSPAdmin {
		t.Fatalf("installation provider claiming msp invite failed: adm=%+v err=%v", adm, err)
	}

	// 2. Client A invite (viewer) for Alice -> scope="client", wrong providers refused.
	caTok, caInv, err := svc.CreateInvite(ctx, owner.ID, "alice@clienta.nz", RoleViewer, []string{clientA})
	if err != nil {
		t.Fatalf("CreateInvite Client A: %v", err)
	}
	if caInv.Scope != InviteScopeClient || caInv.ClientID != clientA {
		t.Fatalf("Client invite scope = (%q, %q), want (client, %s)", caInv.Scope, caInv.ClientID, clientA)
	}
	clientBCB := NewVerifiedOIDCCallback("prov-b", "client", clientB, "https://idp-b.example.nz", "sub-alice")
	if _, err := svc.AcceptInviteWithOIDC(ctx, caTok, "Alice", clientBCB); !errors.Is(err, ErrInviteScopeMismatch) {
		t.Fatalf("client B provider claiming client A invite: got %v want ErrInviteScopeMismatch", err)
	}
	if _, err := svc.AcceptInviteWithOIDC(ctx, caTok, "Alice", installCB); !errors.Is(err, ErrInviteScopeMismatch) {
		t.Fatalf("installation provider claiming client A invite: got %v want ErrInviteScopeMismatch", err)
	}

	// Alice accepts Client A viewer invite with local Passkey.
	aliceKP := newTestPasskey(t, "alice-key")
	aRegID, aRegCh, _, _, err := svc.BeginInviteAcceptance(ctx, caTok, "127.0.0.1:4001")
	if err != nil {
		t.Fatalf("BeginInviteAcceptance: %v", err)
	}
	alice, err := svc.AcceptInvite(ctx, aRegID, caTok, "Alice", "", aliceKP.register(t, aRegCh, rp, 0x45))
	if err != nil {
		t.Fatalf("AcceptInvite Alice: %v", err)
	}
	if alice.Role != RoleNone {
		t.Fatalf("Client-scoped user installation role MUST be none, got %q", alice.Role)
	}

	// 3. Client B invites existing Alice as client_admin on Client B!
	//    (a) Cannot merge without fresh authentication.
	//    (b) After fresh passkey auth, Alice is client_admin on B, STILL viewer on A, and installation role STILL none!
	cbTok, _, err := svc.CreateInvite(ctx, owner.ID, "alice@clienta.nz", RoleClientAdmin, []string{clientB})
	if err != nil {
		t.Fatalf("CreateInvite existing Alice as client_admin on B: %v", err)
	}
	aReg2, aCh2, _, _, _ := svc.BeginInviteAcceptance(ctx, cbTok, "127.0.0.1:4002")
	if _, err := svc.AcceptInvite(ctx, aReg2, cbTok, "Alice", "", aliceKP.register(t, aCh2, rp, 0x45)); !errors.Is(err, ErrFreshAuthRequiredForMerge) {
		t.Fatalf("blind AcceptInvite on existing user: got %v want ErrFreshAuthRequiredForMerge", err)
	}
	if _, err := svc.AcceptInviteForExistingUser(ctx, cbTok, ExistingUserFreshAuth{SourceIP: "127.0.0.1:4002"}); !errors.Is(err, ErrFreshAuthRequiredForMerge) {
		t.Fatalf("merge without fresh auth: got %v want ErrFreshAuthRequiredForMerge", err)
	}
	loginChID, loginCh, _ := svc.BeginPasskeyLogin(ctx, alice.Email, "127.0.0.1:4003")
	assertion := aliceKP.assert(t, loginCh, rp)
	merged, err := svc.AcceptInviteForExistingUser(ctx, cbTok, ExistingUserFreshAuth{
		ChallengeID: loginChID,
		Assertion:   &assertion,
		SourceIP:    "127.0.0.1:4003",
	})
	if err != nil {
		t.Fatalf("AcceptInviteForExistingUser failed: %v", err)
	}
	// CRITICAL ASSERTIONS:
	if merged.Role != RoleNone || merged.IsMSPScope() {
		t.Fatalf("Client invite MUST NOT elevate installation role, got %q", merged.Role)
	}
	if rA, ok := merged.RoleForTenant(clientA); !ok || rA != RoleViewer || merged.CanWriteTenant(clientA) {
		t.Fatalf("Alice MUST stay viewer (read-only) on Client A! got role=%q canWrite=%v", rA, merged.CanWriteTenant(clientA))
	}
	if rB, ok := merged.RoleForTenant(clientB); !ok || rB != RoleClientAdmin || !merged.CanWriteTenant(clientB) {
		t.Fatalf("Alice MUST be client_admin on Client B! got role=%q canWrite=%v", rB, merged.CanWriteTenant(clientB))
	}
	// Alice (client_admin on B, viewer on A) CANNOT invite anyone for Client A nor create an MSP invite!
	if _, _, err := svc.CreateInvite(ctx, merged.ID, "sneaky@clienta.nz", RoleClientAdmin, []string{clientA}); !errors.Is(err, ErrForbidden) {
		t.Fatalf("client_admin on B inviting for A (where viewer): got %v want ErrForbidden", err)
	}
	if _, _, err := svc.CreateInvite(ctx, merged.ID, "sneaky@msp.nz", RoleMSPAdmin, nil); !errors.Is(err, ErrForbidden) {
		t.Fatalf("client_admin on B inviting msp_admin: got %v want ErrForbidden", err)
	}

	// 4. escalation_partner on Client A + viewer on Client B can isolate ONLY on Client A!
	mdrTokA, _, _ := svc.CreateInvite(ctx, owner.ID, "soc@mdr.nz", RoleEscalationPartner, []string{clientA})
	mdrKP := newTestPasskey(t, "mdr-key")
	mReg, mCh, _, _, _ := svc.BeginInviteAcceptance(ctx, mdrTokA, "127.0.0.1:4004")
	mdr, err := svc.AcceptInvite(ctx, mReg, mdrTokA, "MDR", "", mdrKP.register(t, mCh, rp, 0x45))
	if err != nil {
		t.Fatalf("AcceptInvite MDR: %v", err)
	}
	mdrTokB, _, _ := svc.CreateInvite(ctx, owner.ID, "soc@mdr.nz", RoleViewer, []string{clientB})
	mLoginID, mLoginCh, _ := svc.BeginPasskeyLogin(ctx, mdr.Email, "127.0.0.1:4005")
	mAssert := mdrKP.assert(t, mLoginCh, rp)
	mdrMerged, err := svc.AcceptInviteForExistingUser(ctx, mdrTokB, ExistingUserFreshAuth{
		ChallengeID: mLoginID,
		Assertion:   &mAssert,
		SourceIP:    "127.0.0.1:4005",
	})
	if err != nil {
		t.Fatalf("MDR merge viewer on B failed: %v", err)
	}
	if !mdrMerged.CanIsolateTenant(clientA) || mdrMerged.CanIsolateTenant(clientB) {
		t.Fatalf("escalation_partner on A + viewer on B must isolate ONLY on A: A=%v B=%v",
			mdrMerged.CanIsolateTenant(clientA), mdrMerged.CanIsolateTenant(clientB))
	}
	if mdrMerged.CanWriteTenant(clientA) || mdrMerged.CanWriteTenant(clientB) {
		t.Fatalf("escalation_partner/viewer must not have write rights on A or B")
	}

	// 5. OIDC subject pinning: verified login of a DIFFERENT subject from the
	//    RIGHT provider MUST NOT merge an existing user's invite!
	oidcTok1, _, _ := svc.CreateInvite(ctx, owner.ID, "sso@clienta.nz", RoleViewer, []string{clientA})
	origCB := NewVerifiedOIDCCallback("prov-a", "client", clientA, "https://idp-a.example.nz", "sub-real-user")
	ssoAdm, err := svc.AcceptInviteWithOIDC(ctx, oidcTok1, "SSO User", origCB)
	if err != nil {
		t.Fatalf("AcceptInviteWithOIDC sso user: %v", err)
	}
	// Invite the same existing user to Client A as client_admin; attacker logs in via the
	// RIGHT provider ("prov-a", Client A) but with a DIFFERENT subject ("sub-impostor")!
	oidcTok2, _, _ := svc.CreateInvite(ctx, owner.ID, "sso@clienta.nz", RoleClientAdmin, []string{clientA})
	diffSubCB := NewVerifiedOIDCCallback("prov-a", "client", clientA, "https://idp-a.example.nz", "sub-impostor")
	if _, err := svc.AcceptInviteForExistingUser(ctx, oidcTok2, ExistingUserFreshAuth{
		OIDC:     &diffSubCB,
		SourceIP: "127.0.0.1:4006",
	}); !errors.Is(err, ErrFreshAuthRequiredForMerge) {
		t.Fatalf("different OIDC subject from right provider MUST fail with ErrFreshAuthRequiredForMerge, got %v", err)
	}
	// Unforged zero-value VerifiedOIDCCallback (simulating JSON bypass attempt) MUST fail.
	var forgedCB VerifiedOIDCCallback
	if _, err := svc.AcceptInviteForExistingUser(ctx, oidcTok2, ExistingUserFreshAuth{OIDC: &forgedCB}); !errors.Is(err, ErrFreshAuthRequiredForMerge) {
		t.Fatalf("unverified OIDC struct MUST fail, got %v", err)
	}
	// Exact matching (provider|issuer|subject) succeeds!
	ssoUpd, err := svc.AcceptInviteForExistingUser(ctx, oidcTok2, ExistingUserFreshAuth{
		OIDC:     &origCB,
		SourceIP: "127.0.0.1:4007",
	})
	if err != nil {
		t.Fatalf("exact bound OIDC subject merge failed: %v", err)
	}
	if r, ok := ssoUpd.RoleForTenant(clientA); !ok || r != RoleClientAdmin || ssoUpd.ID != ssoAdm.ID {
		t.Fatalf("expected merged SSO user client_admin on A, got %+v", ssoUpd)
	}
}
