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
)

type remoteSessionTestStore struct {
	*MemStore
	overrides map[string]map[string]bool
}

func (s *remoteSessionTestStore) ListClientFeatureOverrides(_ context.Context, tenantID string) (map[string]bool, error) {
	if m, ok := s.overrides[tenantID]; ok {
		out := make(map[string]bool, len(m))
		for k, v := range m {
			out[k] = v
		}
		return out, nil
	}
	return map[string]bool{}, nil
}

func (s *remoteSessionTestStore) SetClientFeatureOverride(_ context.Context, tenantID, flag string, enabled bool, _ string) error {
	if s.overrides == nil {
		s.overrides = make(map[string]map[string]bool)
	}
	if s.overrides[tenantID] == nil {
		s.overrides[tenantID] = make(map[string]bool)
	}
	s.overrides[tenantID][flag] = enabled
	return nil
}

func setupRemoteSessionTestEnv(t *testing.T) (*Server, *remoteSessionTestStore, *auth.Service, *auth.MemStore, approval.RelyingParty) {
	t.Helper()
	rp := approval.RelyingParty{ID: "localhost", Origin: "https://localhost:9443"}
	mem := &remoteSessionTestStore{MemStore: NewMemStore()}
	authStore := auth.NewMemStore()
	now := time.Now().UTC().Truncate(time.Second)
	authSvc, err := auth.NewService(auth.Config{
		RP:    rp,
		Store: authStore,
		Now:   func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("auth.NewService: %v", err)
	}
	srv, err := NewServer(Dependencies{
		CanonicalOrigin: rp.Origin,
		AllowedOrigins:  []string{rp.Origin},
		Store:           mem,
		Auth:            authSvc,
		Now:             func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	return srv, mem, authSvc, authStore, rp
}

func doAuthedJSONReq(t *testing.T, srv *Server, rp approval.RelyingParty, cookie, csrf, method, path string, body any) *httptest.ResponseRecorder {
	t.Helper()
	var buf bytes.Buffer
	if body != nil {
		_ = json.NewEncoder(&buf).Encode(body)
	}
	req := httptest.NewRequest(method, path, &buf)
	req.RemoteAddr = "198.51.100.10:44321"
	req.AddCookie(auth.BuildSessionCookie(cookie))
	req.Header.Set("Origin", rp.Origin)
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	req.Header.Set(auth.RequestHeaderName, auth.RequestHeaderValue)
	req.Header.Set(auth.CSRFHeaderName, csrf)
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	return rec
}

func registerTestAdminWithPasskey(t *testing.T, authSvc *auth.Service, rp approval.RelyingParty, email string, role auth.Role, tenantIDs []string, ownerID string) (admin *auth.Admin, key *apiTestKey, cookie, csrf string) {
	t.Helper()
	ctx := context.Background()
	key = newAPITestKey(t, email)
	if role == auth.RoleOwner {
		regID, ch, err := authSvc.BeginPasskeyRegistration(ctx, email, "127.0.0.1:4200")
		if err != nil {
			t.Fatalf("BeginPasskeyRegistration: %v", err)
		}
		adm, _, err := authSvc.CreateOwner(ctx, regID, email, "Owner", "OwnerStrongPass!1234",
			key.register(t, base64.RawURLEncoding.EncodeToString(ch), rp))
		if err != nil {
			t.Fatalf("CreateOwner: %v", err)
		}
		admin = adm
	} else {
		inv, _, err := authSvc.CreateInvite(ctx, ownerID, email, role, tenantIDs)
		if err != nil {
			t.Fatalf("CreateInvite(%s): %v", role, err)
		}
		regID, ch, _, _, err := authSvc.BeginInviteAcceptance(ctx, inv, "127.0.0.1:4200")
		if err != nil {
			t.Fatalf("BeginInviteAcceptance: %v", err)
		}
		adm, err := authSvc.AcceptInvite(ctx, regID, inv, email, "MemberStrongPass!1234",
			key.register(t, base64.RawURLEncoding.EncodeToString(ch), rp))
		if err != nil {
			t.Fatalf("AcceptInvite: %v", err)
		}
		admin = adm
	}
	c, sess, err := authSvc.RotateSession(ctx, admin.ID, "", "", "127.0.0.1:4200", false)
	if err != nil {
		t.Fatalf("RotateSession: %v", err)
	}
	return admin, key, c, auth.CSRFTokenForSession(sess)
}

func mintRemoteSessionStepUp(t *testing.T, srv *Server, rp approval.RelyingParty, key *apiTestKey, cookie, csrf, clientID, deviceID, mode string) *auth.ActionStepUpProof {
	t.Helper()
	rec := doAuthedJSONReq(t, srv, rp, cookie, csrf, http.MethodPost, "/api/v1/auth/stepup/begin", map[string]any{
		"action_type": StepUpActionDeviceRemoteSession,
		"payload": map[string]any{
			"client_id": clientID,
			"device_id": deviceID,
			"mode":      mode,
		},
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("stepup/begin returned %d: %s", rec.Code, rec.Body.String())
	}
	var out struct {
		StepUpID  string `json:"stepup_id"`
		Challenge string `json:"challenge"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode stepup/begin: %v", err)
	}
	return &auth.ActionStepUpProof{
		StepUpID:  out.StepUpID,
		Assertion: key.assert(t, out.Challenge, rp),
	}
}
