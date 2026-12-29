// SPDX-License-Identifier: AGPL-3.0-only
package api

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/ruru-security/ruru/internal/approval"
	"github.com/ruru-security/ruru/internal/server/auth"
	serverenroll "github.com/ruru-security/ruru/internal/server/enroll"
)

// TestTeamInviteRevokeAndMemberRemoveWriteAudit verifies that revoking a team
// invite and removing a team member each write an audit entry with the admin
// ID as the actor. If either AppendAudit call is removed from its handler,
// this test fails because no matching audit row exists.
func TestTeamInviteRevokeAndMemberRemoveWriteAudit(t *testing.T) {
	t.Parallel()

	rp := approval.RelyingParty{ID: "localhost", Origin: "https://localhost:9443"}
	authSvc, err := auth.NewService(auth.Config{RP: rp})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	mem := NewMemStore()
	ca, _ := serverenroll.NewCA("Ruru Test CA", time.Now())
	srv, err := NewServer(Dependencies{
		CanonicalOrigin: rp.Origin,
		Store:           mem,
		Auth:            authSvc,
		CA:              ca,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	ctx := context.Background()
	ownerKP := newAPITestKey(t, "owner-stepup-invite-revoke")
	regID, regCh, _ := authSvc.BeginPasskeyRegistration(ctx, "owner@ruru.nz", "127.0.0.1:4000")
	owner, _, err := authSvc.CreateOwner(ctx, regID, "owner@ruru.nz", "Owner", "", ownerKP.register(t, base64.RawURLEncoding.EncodeToString(regCh), rp))
	if err != nil {
		t.Fatalf("CreateOwner: %v", err)
	}
	loginID, loginCh, _ := authSvc.BeginPasskeyLogin(ctx, owner.Email, "127.0.0.1:4000")
	cookieTok, sess, err := authSvc.CompletePasskeyLogin(ctx, loginID, owner.Email, "", ownerKP.assert(t, base64.RawURLEncoding.EncodeToString(loginCh), rp), "127.0.0.1:4000")
	if err != nil {
		t.Fatalf("CompletePasskeyLogin: %v", err)
	}
	csrf := auth.CSRFTokenForSession(sess)

	req := func(method, path string, body any) *httptest.ResponseRecorder {
		var buf bytes.Buffer
		if body != nil {
			_ = json.NewEncoder(&buf).Encode(body)
		}
		r := httptest.NewRequest(method, path, &buf)
		r.AddCookie(auth.BuildSessionCookie(cookieTok))
		r.Header.Set("Origin", rp.Origin)
		r.Header.Set(auth.RequestHeaderName, auth.RequestHeaderValue)
		r.Header.Set(auth.CSRFHeaderName, csrf)
		r.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, r)
		return rec
	}

	mintStepUp := func(actionType string, payload any) *auth.ActionStepUpProof {
		rec := req(http.MethodPost, "/api/v1/auth/stepup/begin", map[string]any{
			"action_type": actionType,
			"payload":     payload,
		})
		if rec.Code != http.StatusOK {
			t.Fatalf("stepup/begin(%s): status %d body=%s", actionType, rec.Code, rec.Body.String())
		}
		var out struct {
			StepUpID  string `json:"stepup_id"`
			Challenge string `json:"challenge"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatalf("unmarshal stepup/begin: %v", err)
		}
		return &auth.ActionStepUpProof{
			StepUpID:  out.StepUpID,
			Assertion: ownerKP.assert(t, out.Challenge, rp),
		}
	}

	client, err := mem.CreateClient(ctx, Client{Name: "Acme Ltd"})
	if err != nil {
		t.Fatalf("CreateClient: %v", err)
	}

	// 1. Revoke a pending team invite and check the audit entry.
	_, invite, err := authSvc.CreateInvite(ctx, owner.ID, "leaver@acme.test", auth.RoleViewer, []string{client.ID})
	if err != nil {
		t.Fatalf("CreateInvite: %v", err)
	}
	if rec := req(http.MethodDelete, "/api/v1/team/invites/"+invite.ID, nil); rec.Code != http.StatusOK {
		t.Fatalf("revoke invite returned %d: %s", rec.Code, rec.Body.String())
	}

	audits, err := mem.ListAudit(ctx, AuditQuery{})
	if err != nil {
		t.Fatalf("ListAudit: %v", err)
	}
	if !auditRow(audits, "team.invite_revoked", invite.ID, owner.ID) {
		t.Fatal("no team.invite_revoked audit entry found after revoking a team invite")
	}

	// 2. Remove a team member (disable the client user) and check the audit entry.
	user, err := authSvc.CreateClientUser(ctx, owner.ID, client.ID, "member@acme.test", "Member", auth.RoleViewer, true, "MemberStrongPass!1234")
	if err != nil {
		t.Fatalf("CreateClientUser: %v", err)
	}
	disProof := mintStepUp(StepUpActionTeamDisableAdmin, map[string]any{
		"target_admin_id": user.ID,
	})
	if rec := req(http.MethodPost, "/api/v1/clients/"+client.ID+"/users/"+user.ID+"/disable", map[string]any{
		"stepup": disProof,
	}); rec.Code != http.StatusOK {
		t.Fatalf("disable user returned %d: %s", rec.Code, rec.Body.String())
	}

	audits, err = mem.ListAudit(ctx, AuditQuery{})
	if err != nil {
		t.Fatalf("ListAudit: %v", err)
	}
	if !auditRow(audits, "team.member_removed", user.ID, owner.ID) {
		t.Fatal("no team.member_removed audit entry found after removing a team member")
	}
}

// auditRow reports whether audits contains an entry with the given action,
// target and admin ID actor.
func auditRow(audits []AuditEntry, action, target, actor string) bool {
	for _, a := range audits {
		if a.Action == action && a.Target == target && a.Actor == actor {
			return true
		}
	}
	return false
}
