// SPDX-License-Identifier: AGPL-3.0-only
package api

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/ruru-security/ruru/internal/approval"
	"github.com/ruru-security/ruru/internal/ipc"
	"github.com/ruru-security/ruru/internal/server/auth"
	"github.com/ruru-security/ruru/internal/shield"
)

// TestEICAREndToEndFlow proves Item 8: an EICAR test file detection
// from the Windows Defender Operational log (1116/1117) flows through:
//  1. shield.ParseDefenderEventXML + BuildDefenderLogSnapshot
//  2. Tray state calculation (stays green StateProtected when blocked, no restart needed)
//  3. Server persistence (UpsertDevice with detections)
//  4. Console Detections API (client + fleet + device detail) with strict tenant isolation.
func TestEICAREndToEndFlow(t *testing.T) {
	t.Parallel()

	// Step 1: Parse Defender Operational log 1116 (detect) + 1117 (quarantine) for EICAR.
	eicar1117 := `<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
		<System>
			<EventID>1117</EventID>
			<TimeCreated SystemTime="2026-12-02T08:15:02.5000000Z"/>
		</System>
		<EventData>
			<Data Name="Threat Name">Virus:DOS/EICAR_Test_File</Data>
			<Data Name="Severity Name">Severe</Data>
			<Data Name="Path">file:_C:\Users\Sam\Downloads\eicar.com</Data>
			<Data Name="Action Name">Quarantine</Data>
		</EventData>
	</Event>`
	eicar1116 := `<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
		<System>
			<EventID>1116</EventID>
			<TimeCreated SystemTime="2026-12-02T08:15:01.0000000Z"/>
		</System>
		<EventData>
			<Data Name="Threat Name">Virus:DOS/EICAR_Test_File</Data>
			<Data Name="Severity Name">Severe</Data>
			<Data Name="Path">file:_C:\Users\Sam\Downloads\eicar.com</Data>
		</EventData>
	</Event>`

	ev1117, err := shield.ParseDefenderEventXML(eicar1117)
	if err != nil {
		t.Fatalf("ParseDefenderEventXML(1117): %v", err)
	}
	ev1116, err := shield.ParseDefenderEventXML(eicar1116)
	if err != nil {
		t.Fatalf("ParseDefenderEventXML(1116): %v", err)
	}
	logSnap := shield.BuildDefenderLogSnapshot([]shield.ParsedDefenderEvent{ev1117, ev1116})
	if len(logSnap.Detections) != 1 {
		t.Fatalf("expected 1 deduplicated EICAR detection, got %d", len(logSnap.Detections))
	}
	det := logSnap.Detections[0]
	if det.ThreatName != "Virus:DOS/EICAR_Test_File" || det.ActionTaken != "Quarantine" {
		t.Fatalf("unexpected EICAR detection: %+v", det)
	}

	// Step 2: Blocked threat MUST keep the tray green (StateProtected), not red.
	if logSnap.RestartRequired {
		t.Fatal("quarantined EICAR must not require restart")
	}
	if trayState := ipc.ComputeTrayState(false, logSnap.RestartRequired, false, false, true, true); trayState != ipc.StateProtected {
		t.Fatalf("tray state after blocked EICAR = %s, want protected (green)", trayState)
	}

	// Step 3: Persist EICAR detection onto device in Server store (simulating agent report).
	ctx := context.Background()
	rp := approval.RelyingParty{ID: "localhost", Origin: "https://localhost:9443"}
	authSvc, err := auth.NewService(auth.Config{RP: rp, Store: auth.NewMemStore()})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	store := NewMemStore()
	srv, err := NewServer(Dependencies{
		CanonicalOrigin: rp.Origin,
		AllowedOrigins:  []string{rp.Origin},
		Store:           store,
		Auth:            authSvc,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	ownerKey := newAPITestKey(t, "eicar-owner")
	regID, regCh, _ := authSvc.BeginPasskeyRegistration(ctx, "owner@ruru.nz", "127.0.0.1:4300")
	owner, _, err := authSvc.CreateOwner(ctx, regID, "owner@ruru.nz", "Owner", "", ownerKey.register(t, base64.RawURLEncoding.EncodeToString(regCh), rp))
	if err != nil {
		t.Fatalf("CreateOwner: %v", err)
	}
	lID, lCh, _ := authSvc.BeginPasskeyLogin(ctx, owner.Email, "127.0.0.1:4300")
	ownerTok, _, err := authSvc.CompletePasskeyLogin(ctx, lID, owner.Email, "", ownerKey.assert(t, base64.RawURLEncoding.EncodeToString(lCh), rp), "127.0.0.1:4300")
	if err != nil {
		t.Fatalf("CompletePasskeyLogin owner: %v", err)
	}

	clientA, _ := store.CreateClient(ctx, Client{Name: "Client A"})
	clientB, _ := store.CreateClient(ctx, Client{Name: "Client B"})

	_ = store.UpsertDevice(ctx, Device{
		ID:       "dev-eicar-1",
		TenantID: clientA.ID,
		Hostname: "WIN11-EICAR",
		OSName:   "Windows 11",
		Online:   true,
		Detections: []DetectionSummary{
			{
				DetectedAt:   det.DetectedAt,
				ThreatName:   det.ThreatName,
				ResourcePath: det.ResourcePath,
				ActionTaken:  det.ActionTaken,
				Severity:     det.Severity,
			},
		},
	})

	// Step 4a: Console Client Detections API returns the EICAR detection.
	req := httptest.NewRequest(http.MethodGet, "/api/v1/clients/"+clientA.ID+"/detections", nil)
	req.AddCookie(auth.BuildSessionCookie(ownerTok))
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET client detections status = %d (%s)", rec.Code, rec.Body.String())
	}
	var clientDets DetectionsResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &clientDets); err != nil {
		t.Fatalf("unmarshal detections: %v", err)
	}
	if clientDets.Total != 1 || len(clientDets.Items) != 1 {
		t.Fatalf("expected 1 detection, got %+v", clientDets)
	}
	if clientDets.Items[0].ThreatName != "Virus:DOS/EICAR_Test_File" || clientDets.Items[0].ActionTaken != "Quarantine" {
		t.Fatalf("unexpected console detection item: %+v", clientDets.Items[0])
	}

	// Step 4b: Console Device detail API also includes the EICAR detection.
	devReq := httptest.NewRequest(http.MethodGet, "/api/v1/clients/"+clientA.ID+"/devices/dev-eicar-1", nil)
	devReq.AddCookie(auth.BuildSessionCookie(ownerTok))
	devRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(devRec, devReq)
	if devRec.Code != http.StatusOK {
		t.Fatalf("GET device status = %d", devRec.Code)
	}
	var dev Device
	if err := json.Unmarshal(devRec.Body.Bytes(), &dev); err != nil {
		t.Fatalf("unmarshal device: %v", err)
	}
	if len(dev.Detections) != 1 || dev.Detections[0].ThreatName != "Virus:DOS/EICAR_Test_File" {
		t.Fatalf("device detail missing EICAR detection: %+v", dev.Detections)
	}

	// Step 5: Tenant isolation — Client B viewer gets 403 on Client A detections.
	invTok, _, _ := authSvc.CreateInvite(ctx, owner.ID, "viewer@clientb.nz", auth.RoleViewer, []string{clientB.ID})
	vKey := newAPITestKey(t, "eicar-viewer-b")
	vRegID, vRegCh, _, _, _ := authSvc.BeginInviteAcceptance(ctx, invTok, "127.0.0.1:4301")
	vAdmin, err := authSvc.AcceptInvite(ctx, vRegID, invTok, "Viewer B", "", vKey.register(t, base64.RawURLEncoding.EncodeToString(vRegCh), rp))
	if err != nil {
		t.Fatalf("AcceptInvite viewer: %v", err)
	}
	vlID, vlCh, _ := authSvc.BeginPasskeyLogin(ctx, vAdmin.Email, "127.0.0.1:4301")
	vTok, _, err := authSvc.CompletePasskeyLogin(ctx, vlID, vAdmin.Email, "", vKey.assert(t, base64.RawURLEncoding.EncodeToString(vlCh), rp), "127.0.0.1:4301")
	if err != nil {
		t.Fatalf("CompletePasskeyLogin viewer: %v", err)
	}

	crossReq := httptest.NewRequest(http.MethodGet, "/api/v1/clients/"+clientA.ID+"/detections", nil)
	crossReq.AddCookie(auth.BuildSessionCookie(vTok))
	crossRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(crossRec, crossReq)
	if crossRec.Code != http.StatusForbidden {
		t.Fatalf("ISOLATION FAILURE: Client B viewer got %d on Client A detections, want 403", crossRec.Code)
	}
}
