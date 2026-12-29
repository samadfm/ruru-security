// SPDX-License-Identifier: AGPL-3.0-only
package api

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ruru-security/ruru/internal/approval"
	"github.com/ruru-security/ruru/internal/release"
	"github.com/ruru-security/ruru/internal/server/auth"
)

func buildSignedReleaseZipForTest(t *testing.T, priv ed25519.PrivateKey, keyID string, counter uint64, version string, now time.Time) []byte {
	t.Helper()
	bin := []byte("ruru-agent-payload-" + version)
	sum := sha256.Sum256(bin)
	mf := release.Manifest{
		Format:         1,
		ReleaseCounter: counter,
		Version:        version,
		CreatedAt:      now.Format(time.RFC3339),
		ExpiresAt:      now.Add(180 * 24 * time.Hour).Format(time.RFC3339),
		KeyID:          keyID,
		Artifacts: []release.Artifact{{
			OS:        "linux",
			Arch:      "amd64",
			Component: "ruru-agent",
			Filename:  "linux-amd64/ruru-agent",
			Size:      int64(len(bin)),
			SHA256:    hex.EncodeToString(sum[:]),
		}},
	}
	mfBytes, err := json.Marshal(mf)
	if err != nil {
		t.Fatal(err)
	}
	sig := ed25519.Sign(priv, mfBytes)

	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, e := range []struct {
		name string
		data []byte
	}{
		{"manifest.json", mfBytes},
		{"manifest.sig", sig},
		{"linux-amd64/ruru-agent", bin},
	} {
		hdr := &zip.FileHeader{Name: e.name, Method: zip.Deflate}
		hdr.SetMode(0o644)
		w, err := zw.CreateHeader(hdr)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(e.data); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// TestReleaseUploadOwnerStepUpAndClientRollout verifies B-047 item 3:
//   - Owner-only enforcement (non-owner gets 403).
//   - Passkey step-up required on upload.
//   - Signed zip verified in memory (R2.3), stored, audited, and rollback rejected.
//   - Per-Client rollout policy supports automatic, pinned, and paused + audit.
func TestReleaseUploadOwnerStepUpAndClientRollout(t *testing.T) {
	ctx := context.Background()
	now := time.Now().UTC()

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	keys, err := release.NewKeySet(release.PinnedKey{KeyID: "test-key-1", PublicKey: pub})
	if err != nil {
		t.Fatal(err)
	}

	rp := approval.RelyingParty{ID: "localhost", Origin: "https://localhost:9443"}
	authStore := auth.NewMemStore()
	authSvc, err := auth.NewService(auth.Config{RP: rp, Store: authStore})
	if err != nil {
		t.Fatal(err)
	}
	store := NewMemStore()
	client, err := store.CreateClient(ctx, Client{Name: "Rollout Client"})
	if err != nil {
		t.Fatal(err)
	}

	srv, err := NewServer(Dependencies{
		CanonicalOrigin: "https://localhost:9443",
		AllowedOrigins:  []string{"https://localhost:9443"},
		Store:           store,
		Auth:            authSvc,
		ReleaseKeys:     &keys,
		ReleaseStoreDir: t.TempDir(),
	})
	if err != nil {
		t.Fatal(err)
	}

	// Register an MSP owner with a passkey and a viewer admin.
	ownerKey := newAPITestKey(t, "release-owner-key")
	regID, regCh, err := authSvc.BeginPasskeyRegistration(ctx, "owner@ruru.local", "127.0.0.1:4200")
	if err != nil {
		t.Fatal(err)
	}
	owner, _, err := authSvc.CreateOwner(ctx, regID, "owner@ruru.local", "Owner", "", ownerKey.register(t, base64.RawURLEncoding.EncodeToString(regCh), rp))
	if err != nil {
		t.Fatal(err)
	}
	ownerCookie, ownerSess, err := authSvc.RotateSession(ctx, owner.ID, "", "", "127.0.0.1:4200", false)
	if err != nil {
		t.Fatal(err)
	}
	ownerCSRF := auth.CSRFTokenForSession(ownerSess)

	invPlain, _, err := authSvc.CreateInvite(ctx, owner.ID, "viewer@ruru.local", auth.RoleViewer, []string{client.ID})
	if err != nil {
		t.Fatal(err)
	}
	vKey := newAPITestKey(t, "release-viewer-key")
	vRegID, vRegCh, err := authSvc.BeginPasskeyRegistration(ctx, "viewer@ruru.local", "127.0.0.1:4200")
	if err != nil {
		t.Fatal(err)
	}
	viewer, err := authSvc.AcceptInvite(ctx, vRegID, invPlain, "Viewer", "", vKey.register(t, base64.RawURLEncoding.EncodeToString(vRegCh), rp))
	if err != nil {
		t.Fatal(err)
	}
	viewerCookie, viewerSess, err := authSvc.RotateSession(ctx, viewer.ID, "", "", "127.0.0.1:4200", false)
	if err != nil {
		t.Fatal(err)
	}
	viewerCSRF := auth.CSRFTokenForSession(viewerSess)

	doJSON := func(method, path string, body any, cookieVal, csrfVal string) *httptest.ResponseRecorder {
		t.Helper()
		var rdr *bytes.Reader
		if body != nil {
			raw, _ := json.Marshal(body)
			rdr = bytes.NewReader(raw)
		} else {
			rdr = bytes.NewReader(nil)
		}
		req := httptest.NewRequest(method, path, rdr)
		req.Header.Set("Origin", rp.Origin)
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		req.Header.Set(auth.RequestHeaderName, auth.RequestHeaderValue)
		req.Header.Set(auth.CSRFHeaderName, csrfVal)
		req.Header.Set("Content-Type", "application/json")
		req.AddCookie(auth.BuildSessionCookie(cookieVal))
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		return rec
	}

	mintUploadStepUp := func(shaHex string) *auth.ActionStepUpProof {
		t.Helper()
		rec := doJSON(http.MethodPost, "/api/v1/auth/stepup/begin", map[string]any{
			"action_type": StepUpActionReleaseUpload,
			"payload":     map[string]any{"bundle_sha256": shaHex},
		}, ownerCookie, ownerCSRF)
		if rec.Code != http.StatusOK {
			t.Fatalf("stepup/begin = %d: %s", rec.Code, rec.Body.String())
		}
		var out struct {
			StepUpID  string `json:"stepup_id"`
			Challenge string `json:"challenge"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		return &auth.ActionStepUpProof{
			StepUpID:  out.StepUpID,
			Assertion: ownerKey.assert(t, out.Challenge, rp),
		}
	}

	zipV1 := buildSignedReleaseZipForTest(t, priv, "test-key-1", 1, "1.0.0", now)
	sumV1 := sha256.Sum256(zipV1)
	shaV1 := hex.EncodeToString(sumV1[:])

	// 1. Non-owner is refused with 403.
	recViewer := doJSON(http.MethodPost, "/api/v1/releases", map[string]any{
		"bundle_b64": base64.StdEncoding.EncodeToString(zipV1),
	}, viewerCookie, viewerCSRF)
	if recViewer.Code != http.StatusForbidden {
		t.Fatalf("viewer upload status = %d, want 403", recViewer.Code)
	}

	// 2. Owner without passkey step-up is refused with 403 step_up_required.
	recNoSU := doJSON(http.MethodPost, "/api/v1/releases", map[string]any{
		"bundle_b64": base64.StdEncoding.EncodeToString(zipV1),
	}, ownerCookie, ownerCSRF)
	if recNoSU.Code != http.StatusForbidden || !strings.Contains(recNoSU.Body.String(), "step_up_required") {
		t.Fatalf("upload without step-up = %d %s, want 403 step_up_required", recNoSU.Code, recNoSU.Body.String())
	}

	// 3. Owner with valid passkey step-up succeeds (201).
	recOK := doJSON(http.MethodPost, "/api/v1/releases", map[string]any{
		"bundle_b64": base64.StdEncoding.EncodeToString(zipV1),
		"stepup":     mintUploadStepUp(shaV1),
	}, ownerCookie, ownerCSRF)
	if recOK.Code != http.StatusCreated {
		t.Fatalf("valid release upload = %d: %s", recOK.Code, recOK.Body.String())
	}
	var saved AgentRelease
	if err := json.Unmarshal(recOK.Body.Bytes(), &saved); err != nil {
		t.Fatal(err)
	}
	if saved.ID == "" || saved.Version != "1.0.0" || saved.ReleaseCounter != 1 {
		t.Fatalf("unexpected saved release: %+v", saved)
	}

	// 4. Re-uploading same counter (rollback) fails with 409 Conflict.
	recReplay := doJSON(http.MethodPost, "/api/v1/releases", map[string]any{
		"bundle_b64": base64.StdEncoding.EncodeToString(zipV1),
		"stepup":     mintUploadStepUp(shaV1),
	}, ownerCookie, ownerCSRF)
	if recReplay.Code != http.StatusConflict {
		t.Fatalf("rollback upload status = %d (%s), want 409", recReplay.Code, recReplay.Body.String())
	}

	// 5. Client rollout policy: default automatic -> pinned -> paused.
	recGet := doJSON(http.MethodGet, "/api/v1/clients/"+client.ID+"/rollout", nil, ownerCookie, ownerCSRF)
	if recGet.Code != http.StatusOK || !strings.Contains(recGet.Body.String(), `"mode":"automatic"`) {
		t.Fatalf("GET rollout = %d %s", recGet.Code, recGet.Body.String())
	}
	recPin := doJSON(http.MethodPut, "/api/v1/clients/"+client.ID+"/rollout", map[string]any{
		"mode":              RolloutModePinned,
		"pinned_release_id": saved.ID,
	}, ownerCookie, ownerCSRF)
	if recPin.Code != http.StatusOK || !strings.Contains(recPin.Body.String(), saved.ID) {
		t.Fatalf("PUT rollout pinned = %d %s", recPin.Code, recPin.Body.String())
	}
	recPause := doJSON(http.MethodPut, "/api/v1/clients/"+client.ID+"/rollout", map[string]any{
		"mode": RolloutModePaused,
	}, ownerCookie, ownerCSRF)
	if recPause.Code != http.StatusOK || !strings.Contains(recPause.Body.String(), `"mode":"paused"`) {
		t.Fatalf("PUT rollout paused = %d %s", recPause.Code, recPause.Body.String())
	}

	// 6. Verify audit trail recorded release.upload and rollout.update.
	audits, err := store.ListAudit(ctx, AuditQuery{Limit: 50})
	if err != nil {
		t.Fatal(err)
	}
	var sawUpload, sawRollout bool
	for _, a := range audits {
		if a.Action == "release.upload" {
			sawUpload = true
		}
		if a.Action == "rollout.update" {
			sawRollout = true
		}
	}
	if !sawUpload || !sawRollout {
		t.Fatalf("missing audit entries: release.upload=%v rollout.update=%v", sawUpload, sawRollout)
	}
}

func TestMigration0012ReleasesAndRolloutRLS(t *testing.T) {
	p := filepath.Join("..", "..", "..", "server", "migrations", "0012_b047_releases_and_rollout.sql")
	raw, err := os.ReadFile(p)
	if err != nil {
		t.Fatalf("read migration 0012: %v", err)
	}
	sql := string(raw)
	for _, want := range []string{
		"CREATE TABLE agent_releases",
		"UNIQUE (key_id, release_counter)",
		"CREATE TABLE client_rollout_policies",
		"ENABLE ROW LEVEL SECURITY",
		"FORCE ROW LEVEL SECURITY",
		"CREATE POLICY ruru_tenant_isolation ON client_rollout_policies",
		"GRANT SELECT, INSERT, UPDATE, DELETE ON agent_releases, client_rollout_policies TO ruru_app",
	} {
		if !strings.Contains(sql, want) {
			t.Fatalf("migration 0012 missing %q", want)
		}
	}
}
