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

// TestTeamInviteWritesAuditEvent verifies that inviting a team member writes a
// team.invited audit entry. If the AppendAudit call is removed from
// handleCreateTeamInvite, this test fails because no matching audit row exists.
func TestTeamInviteWritesAuditEvent(t *testing.T) {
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
	ownerKP := newAPITestKey(t, "owner-stepup-team-invite")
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

	proof := mintStepUp(StepUpActionTeamInvite, map[string]any{
		"email":      "new.member@acme.test",
		"role":       "viewer",
		"tenant_ids": []string{client.ID},
	})
	rec := req(http.MethodPost, "/api/v1/team/invites", map[string]any{
		"email":      "new.member@acme.test",
		"role":       "viewer",
		"tenant_ids": []string{client.ID},
		"stepup":     proof,
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("invite returned %d: %s", rec.Code, rec.Body.String())
	}
	var invResp struct {
		Invite auth.Invite `json:"invite"`
	}
	if err := json.NewDecoder(rec.Body).Decode(&invResp); err != nil {
		t.Fatalf("decode invite: %v", err)
	}
	if invResp.Invite.Email != "new.member@acme.test" {
		t.Fatalf("invite email = %q, want %q", invResp.Invite.Email, "new.member@acme.test")
	}

	audits, err := mem.ListAudit(ctx, AuditQuery{})
	if err != nil {
		t.Fatalf("ListAudit: %v", err)
	}
	found := false
	for _, a := range audits {
		if a.Action == "team.invited" && a.Target == invResp.Invite.ID {
			if a.Actor != owner.ID {
				t.Fatalf("audit actor = %q, want %q", a.Actor, owner.ID)
			}
			if a.Details["email"] != "new.member@acme.test" {
				t.Fatalf("audit email = %q, want %q", a.Details["email"], "new.member@acme.test")
			}
			if a.Details["role"] != "viewer" {
				t.Fatalf("audit role = %q, want %q", a.Details["role"], "viewer")
			}
			found = true
			break
		}
	}
	if !found {
		t.Fatal("no team.invited audit entry found after inviting a team member")
	}
}
