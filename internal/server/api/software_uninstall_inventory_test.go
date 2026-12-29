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

func TestSoftwareUninstallInventoryPath(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	now := time.Date(2026, 12, 28, 10, 0, 0, 0, time.UTC)
	rp := approval.RelyingParty{ID: "localhost", Origin: "https://localhost:9443"}

	memStore := NewMemStore()
	authStore := auth.NewMemStore()
	authSvc, err := auth.NewService(auth.Config{
		RP:              rp,
		Store:           authStore,
		Now:             func() time.Time { return now },
		BreachedChecker: auth.NewDefaultBreachedChecker(),
	})
	if err != nil {
		t.Fatal(err)
	}
	srv, err := NewServer(Dependencies{
		Store:           memStore,
		Auth:            authSvc,
		Now:             func() time.Time { return now },
		CanonicalOrigin: rp.Origin,
		AllowedOrigins:  []string{rp.Origin},
	})
	if err != nil {
		t.Fatal(err)
	}
	h := srv.Handler()

	ownerKey := newAPITestKey(t, "inv-uninstall-owner")
	regID, regCh, err := authSvc.BeginPasskeyRegistration(ctx, "owner@ruru.local", "127.0.0.1:4200")
	if err != nil {
		t.Fatal(err)
	}
	owner, _, err := authSvc.CreateOwner(ctx, regID, "owner@ruru.local", "Owner", "OwnerStrongPass!1234",
		ownerKey.register(t, base64.RawURLEncoding.EncodeToString(regCh), rp))
	if err != nil {
		t.Fatal(err)
	}
	ownerCookie, ownerSess, err := authSvc.RotateSession(ctx, owner.ID, "", "", "127.0.0.1:4200", false)
	if err != nil {
		t.Fatal(err)
	}
	ownerCSRF := auth.CSRFTokenForSession(ownerSess)

	clientA, err := memStore.CreateClient(ctx, Client{Name: "Client A", DefaultModules: DefaultRecommendedModules()})
	if err != nil {
		t.Fatal(err)
	}
	clientB, err := memStore.CreateClient(ctx, Client{Name: "Client B", DefaultModules: DefaultRecommendedModules()})
	if err != nil {
		t.Fatal(err)
	}

	// Invite a Viewer on Client A.
	vTok, _, err := authSvc.CreateInvite(ctx, owner.ID, "viewer@clienta.test", auth.RoleViewer, []string{clientA.ID})
	if err != nil {
		t.Fatal(err)
	}
	vChID, vCh, _, _, err := authSvc.BeginInviteAcceptance(ctx, vTok, "127.0.0.1:4210")
	if err != nil {
		t.Fatal(err)
	}
	vKey := newAPITestKey(t, "inv-uninstall-viewer")
	viewer, err := authSvc.AcceptInvite(ctx, vChID, vTok, "Viewer", "ViewerStrongPass!9876",
		vKey.register(t, base64.RawURLEncoding.EncodeToString(vCh), rp))
	if err != nil {
		t.Fatal(err)
	}
	viewerCookie, viewerSess, err := authSvc.RotateSession(ctx, viewer.ID, "", "", "127.0.0.1:4210", false)
	if err != nil {
		t.Fatal(err)
	}
	viewerCSRF := auth.CSRFTokenForSession(viewerSess)

	devA, _ := newUUIDv4()
	devB, _ := newUUIDv4()
	msiGUID := "{23170F69-40C1-2702-2408-000001000000}"
	deniedGUID := "{AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE}"

	for _, d := range []Device{
		{
			ID: devA, TenantID: clientA.ID, Hostname: "A-PC-01", OSName: "Windows 11 Pro", Status: "active", LastSeen: now,
			Software: []SoftwareSummary{
				{
					Name:           "7-Zip 24.08 (x64 edition)",
					Version:        "24.08.00.0",
					Publisher:      "Igor Pavlov",
					RegistryKey:    `SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\` + msiGUID,
					MSIProductCode: msiGUID,
					InstallSource:  "msi",
				},
				{
					Name:          "Acme CLI",
					Version:       "1.2.3",
					Publisher:     "Acme Corp",
					RegistryKey:   `SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Acme.CLI`,
					InstallSource: "winget",
				},
				{
					Name:           "CrowdStrike Windows Sensor",
					Version:        "7.10.0",
					Publisher:      "CrowdStrike, Inc.",
					RegistryKey:    `SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\` + deniedGUID,
					MSIProductCode: deniedGUID,
					InstallSource:  "msi",
				},
			},
		},
		{
			ID: devB, TenantID: clientB.ID, Hostname: "B-PC-01", OSName: "Windows 11 Pro", Status: "active", LastSeen: now,
			Software: []SoftwareSummary{
				{
					Name:           "7-Zip 24.08 (x64 edition)",
					Version:        "24.08.00.0",
					Publisher:      "Igor Pavlov",
					MSIProductCode: msiGUID,
					InstallSource:  "msi",
				},
			},
		},
	} {
		if err := memStore.UpsertDevice(ctx, d); err != nil {
			t.Fatal(err)
		}
	}

	doReq := func(method, path string, body any, ck, csrf string) *httptest.ResponseRecorder {
		t.Helper()
		var buf bytes.Buffer
		if body != nil {
			_ = json.NewEncoder(&buf).Encode(body)
		}
		req := httptest.NewRequest(method, path, &buf)
		req.AddCookie(auth.BuildSessionCookie(ck))
		req.Header.Set("Origin", rp.Origin)
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		req.Header.Set(auth.RequestHeaderName, auth.RequestHeaderValue)
		if csrf != "" {
			req.Header.Set(auth.CSRFHeaderName, csrf)
		}
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	mintStepUp := func(clientID, pkgID, version string, targets []string) *auth.ActionStepUpProof {
		t.Helper()
		payload := map[string]any{
			"client_id":    clientID,
			"package_id":   pkgID,
			"version":      version,
			"target_ids":   targets,
			"target_count": len(targets),
		}
		rec := doReq(http.MethodPost, "/api/v1/auth/stepup/begin", map[string]any{
			"action_type": StepUpActionSoftwareUninstall,
			"payload":     payload,
		}, ownerCookie, ownerCSRF)
		if rec.Code != http.StatusOK {
			t.Fatalf("stepup/begin: %d %s", rec.Code, rec.Body.String())
		}
		var out struct {
			StepUpID  string `json:"stepup_id"`
			Challenge string `json:"challenge"`
		}
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return &auth.ActionStepUpProof{
			StepUpID:  out.StepUpID,
			Assertion: ownerKey.assert(t, out.Challenge, rp),
		}
	}

	t.Run("viewer gets 403", func(t *testing.T) {
		rec := doReq(http.MethodPost, "/api/v1/clients/"+clientA.ID+"/software/uninstall", map[string]any{
			"targets":          []string{devA},
			"source":           "msi",
			"msi_product_code": msiGUID,
			"display_name":     "7-Zip 24.08 (x64 edition)",
			"publisher":        "Igor Pavlov",
			"version":          "24.08.00.0",
		}, viewerCookie, viewerCSRF)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("viewer = %d %s, want 403", rec.Code, rec.Body.String())
		}
	})

	t.Run("other client device gets 404", func(t *testing.T) {
		rec := doReq(http.MethodPost, "/api/v1/clients/"+clientA.ID+"/software/uninstall", map[string]any{
			"targets":          []string{devB},
			"source":           "msi",
			"msi_product_code": msiGUID,
			"display_name":     "7-Zip 24.08 (x64 edition)",
			"publisher":        "Igor Pavlov",
			"version":          "24.08.00.0",
		}, ownerCookie, ownerCSRF)
		if rec.Code != http.StatusNotFound {
			t.Fatalf("other client device = %d %s, want 404", rec.Code, rec.Body.String())
		}
	})

	t.Run("denied product gets 400", func(t *testing.T) {
		rec := doReq(http.MethodPost, "/api/v1/clients/"+clientA.ID+"/software/uninstall", map[string]any{
			"targets":          []string{devA},
			"source":           "msi",
			"msi_product_code": deniedGUID,
			"display_name":     "CrowdStrike Windows Sensor",
			"publisher":        "CrowdStrike, Inc.",
			"version":          "7.10.0",
		}, ownerCookie, ownerCSRF)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("denied product = %d %s, want 400", rec.Code, rec.Body.String())
		}
	})

	t.Run("exe source gets 400", func(t *testing.T) {
		rec := doReq(http.MethodPost, "/api/v1/clients/"+clientA.ID+"/software/uninstall", map[string]any{
			"targets":      []string{devA},
			"source":       "exe",
			"display_name": "Some EXE App",
			"publisher":    "Acme",
			"version":      "1.0",
		}, ownerCookie, ownerCSRF)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("exe source = %d %s, want 400", rec.Code, rec.Body.String())
		}
	})

	t.Run("valid MSI inventory uninstall creates identity-only signed command", func(t *testing.T) {
		proof := mintStepUp(clientA.ID, msiGUID, "24.08.00.0", []string{devA})
		rec := doReq(http.MethodPost, "/api/v1/clients/"+clientA.ID+"/software/uninstall", map[string]any{
			"targets":          []string{devA},
			"source":           "msi",
			"msi_product_code": msiGUID,
			"display_name":     "7-Zip 24.08 (x64 edition)",
			"publisher":        "Igor Pavlov",
			"version":          "24.08.00.0",
			"stepup":           proof,
		}, ownerCookie, ownerCSRF)
		if rec.Code != http.StatusCreated {
			t.Fatalf("valid MSI = %d %s, want 201", rec.Code, rec.Body.String())
		}
		var resp struct {
			Command SignedCommandRecord `json:"command"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
			t.Fatal(err)
		}
		var params map[string]any
		if err := json.Unmarshal(resp.Command.Envelope.Params, &params); err != nil {
			t.Fatal(err)
		}
		if _, hasCmdLine := params["uninstall_string"]; hasCmdLine {
			t.Fatalf("identity-only signed command must NOT contain uninstall_string: %v", params)
		}
		if params["source"] != "msi" || params["msi_product_code"] != msiGUID {
			t.Fatalf("unexpected params: %v", params)
		}
	})

	t.Run("valid winget inventory uninstall creates identity-only signed command", func(t *testing.T) {
		proof := mintStepUp(clientA.ID, "Acme.CLI", "1.2.3", []string{devA})
		rec := doReq(http.MethodPost, "/api/v1/clients/"+clientA.ID+"/software/uninstall", map[string]any{
			"targets":      []string{devA},
			"source":       "winget",
			"package_id":   "Acme.CLI",
			"display_name": "Acme CLI",
			"publisher":    "Acme Corp",
			"version":      "1.2.3",
			"stepup":       proof,
		}, ownerCookie, ownerCSRF)
		if rec.Code != http.StatusCreated {
			t.Fatalf("valid winget = %d %s, want 201", rec.Code, rec.Body.String())
		}
		var resp struct {
			Command SignedCommandRecord `json:"command"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
			t.Fatal(err)
		}
		var params map[string]any
		if err := json.Unmarshal(resp.Command.Envelope.Params, &params); err != nil {
			t.Fatal(err)
		}
		if _, hasCmdLine := params["uninstall_string"]; hasCmdLine {
			t.Fatalf("identity-only signed command must NOT contain uninstall_string: %v", params)
		}
		if params["source"] != "winget" || params["package_id"] != "Acme.CLI" {
			t.Fatalf("unexpected params: %v", params)
		}
	})

	t.Run("feature software_install off gets 403", func(t *testing.T) {
		if _, err := memStore.SetFeatureFlag(ctx, string(FeatureFlagSoftwareInstall), false, owner.ID); err != nil {
			t.Fatal(err)
		}
		rec := doReq(http.MethodPost, "/api/v1/clients/"+clientA.ID+"/software/uninstall", map[string]any{
			"targets":          []string{devA},
			"source":           "msi",
			"msi_product_code": msiGUID,
			"display_name":     "7-Zip 24.08 (x64 edition)",
			"publisher":        "Igor Pavlov",
			"version":          "24.08.00.0",
		}, ownerCookie, ownerCSRF)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("feature off = %d %s, want 403", rec.Code, rec.Body.String())
		}
	})
}
