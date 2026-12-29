// SPDX-License-Identifier: AGPL-3.0-only
package api

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/ruru-security/ruru/internal/approval"
	"github.com/ruru-security/ruru/internal/server/auth"
	serverenroll "github.com/ruru-security/ruru/internal/server/enroll"
)

func buildTestCSRPEM(t *testing.T) []byte {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, priv)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})
}

func TestDeviceLimitEnrollmentEntersPendingAndRaisesMSPAlert(t *testing.T) {
	ctx := context.Background()
	now := time.Now().UTC()
	rp := approval.RelyingParty{ID: "localhost", Origin: "https://localhost:9443"}
	authStore := auth.NewMemStore()
	authSvc, err := auth.NewService(auth.Config{RP: rp, Store: authStore, Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	memStore := NewMemStore()
	ca, err := serverenroll.NewCA("Test MSP CA", now)
	if err != nil {
		t.Fatal(err)
	}
	srv, err := NewServer(Dependencies{
		CanonicalOrigin: rp.Origin,
		AllowedOrigins:  []string{rp.Origin},
		InstallMode:     InstallModeProvider,
		Store:           memStore,
		Auth:            authSvc,
		CA:              ca,
		Now:             func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}

	ownerKey := newAPITestKey(t, "limit-owner")
	regID, regCh, _ := authSvc.BeginPasskeyRegistration(ctx, "owner@ruru.local", "127.0.0.1:4200")
	owner, _, err := authSvc.CreateOwner(ctx, regID, "owner@ruru.local", "Owner", "OwnerStrongPass!1234", ownerKey.register(t, base64.RawURLEncoding.EncodeToString(regCh), rp))
	if err != nil {
		t.Fatal(err)
	}
	ownerCk, _, _ := authSvc.RotateSession(ctx, owner.ID, "", "", "127.0.0.1:4200", false)

	limitedClient, err := memStore.CreateClient(ctx, Client{
		Name:        "Nikau Freight",
		Country:     "NZ",
		DeviceLimit: 2,
	})
	if err != nil {
		t.Fatal(err)
	}
	plainTok, _, err := memStore.CreateToken(ctx, limitedClient.ID, "fleet", 5, time.Hour, false)
	if err != nil {
		t.Fatal(err)
	}
	enroller := &serverenroll.Enroller{CA: ca, Store: memStore, Now: func() time.Time { return now }}

	// First 2 enrollments are within device_limit=2 -> active, 0 alerts.
	for i := 1; i <= 2; i++ {
		res, err := enroller.Enroll(ctx, serverenroll.Request{
			Token:    plainTok,
			CSRPEM:   buildTestCSRPEM(t),
			Hostname: fmt.Sprintf("NIKAU-PC-%02d", i),
		})
		if err != nil {
			t.Fatalf("enroll %d: %v", i, err)
		}
		if res.Status != "active" {
			t.Fatalf("enroll %d status = %q, want active", i, res.Status)
		}
	}
	if alerts, _ := memStore.ListAlerts(ctx, limitedClient.ID); len(alerts) != 0 {
		t.Fatalf("expected 0 alerts within device limit, got %+v", alerts)
	}

	// Third enrollment exceeds device_limit=2: succeeds as pending and raises an MSP alert.
	res3, err := enroller.Enroll(ctx, serverenroll.Request{
		Token:    plainTok,
		CSRPEM:   buildTestCSRPEM(t),
		Hostname: "NIKAU-PC-03",
	})
	if err != nil {
		t.Fatalf("enroll 3 past limit must not fail silently: %v", err)
	}
	if res3.Status != "pending" {
		t.Fatalf("enroll 3 returned status = %q, want pending", res3.Status)
	}
	dev3, err := memStore.GetDevice(ctx, limitedClient.ID, res3.DeviceID)
	if err != nil || dev3.Status != "pending" {
		t.Fatalf("stored device 3 = (%+v, %v), want pending", dev3, err)
	}

	alerts, err := memStore.ListAlerts(ctx, limitedClient.ID)
	if err != nil || len(alerts) != 1 {
		t.Fatalf("alerts after limit exceeded = (%+v, %v), want 1 alert", alerts, err)
	}
	if alerts[0].Category != "device_limit" || alerts[0].Severity != "high" || alerts[0].DeviceID != res3.DeviceID {
		t.Fatalf("unexpected device_limit alert: %+v", alerts[0])
	}

	// Confirm the MSP installation dashboard includes the raised high-severity alert.
	dashReq := httptest.NewRequest(http.MethodGet, "/api/v1/dashboards/installation", nil)
	dashReq.AddCookie(auth.BuildSessionCookie(ownerCk))
	dashReq.Header.Set("Origin", rp.Origin)
	dashReq.Header.Set("Sec-Fetch-Site", "same-origin")
	dashReq.Header.Set(auth.RequestHeaderName, auth.RequestHeaderValue)
	dashRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(dashRec, dashReq)
	if dashRec.Code != http.StatusOK {
		t.Fatalf("installation dashboard = %d: %s", dashRec.Code, dashRec.Body.String())
	}
	var dash InstallationDashboard
	_ = json.Unmarshal(dashRec.Body.Bytes(), &dash)
	if dash.OpenAlertsBySeverity["high"] < 1 {
		t.Fatalf("expected high alert on MSP installation dashboard, got %+v", dash.OpenAlertsBySeverity)
	}
}

func TestPgStoreDeviceLimitConcurrentEnrollment(t *testing.T) {
	s := newPg(t)
	bg := context.Background()
	msp := asMSP(bg)
	now := time.Now().UTC()

	clientA, err := s.CreateClient(msp, Client{
		Name:           "Rimu Engineering",
		Country:        "NZ",
		DeviceLimit:    2,
		DefaultModules: DefaultRecommendedModules(),
	})
	if err != nil {
		t.Fatal(err)
	}
	plainTok, _, err := s.CreateToken(msp, clientA.ID, "concurrent", 6, time.Hour, false)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := serverenroll.NewCA("Rimu MSP CA", now)
	if err != nil {
		t.Fatal(err)
	}
	enroller := &serverenroll.Enroller{CA: ca, Store: s, Now: time.Now}

	var (
		wg         sync.WaitGroup
		mu         sync.Mutex
		activeCnt  int
		pendingCnt int
		enrollErrs []error
	)
	for i := 0; i < 6; i++ {
		csrBytes := buildTestCSRPEM(t)
		host := fmt.Sprintf("RIMU-HOST-%02d", i+1)
		wg.Add(1)
		go func() {
			defer wg.Done()
			res, err := enroller.Enroll(bg, serverenroll.Request{
				Token:    plainTok,
				CSRPEM:   csrBytes,
				Hostname: host,
			})
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				enrollErrs = append(enrollErrs, err)
				return
			}
			switch res.Status {
			case "active":
				activeCnt++
			case "pending":
				pendingCnt++
			}
		}()
	}
	wg.Wait()
	if len(enrollErrs) > 0 {
		t.Fatalf("unexpected enrollment errors: %v", enrollErrs)
	}
	if activeCnt != 2 || pendingCnt != 4 {
		t.Fatalf("concurrent enrollment with device_limit=2 produced active=%d pending=%d, want active=2 pending=4", activeCnt, pendingCnt)
	}

	alerts, err := s.ListAlerts(msp, clientA.ID)
	if err != nil {
		t.Fatalf("ListAlerts: %v", err)
	}
	limitAlerts := 0
	for _, a := range alerts {
		if a.Category == "device_limit" && a.Detail != "" {
			limitAlerts++
		}
	}
	if limitAlerts != 4 {
		t.Fatalf("device_limit alerts in PostgreSQL = %d, want 4 (all=%+v)", limitAlerts, alerts)
	}
}
