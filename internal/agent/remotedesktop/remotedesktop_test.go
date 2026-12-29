// SPDX-License-Identifier: AGPL-3.0-only
package remotedesktop

import (
	"testing"
	"time"
)

func TestConsentAcceptDenyAndDisconnectKillSwitch(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 30, 10, 0, 0, 0, time.UTC)
	var disconnected []string
	mgr := NewManager(Config{
		Now: func() time.Time { return now },
		OnDisconnect: func(sessionID string) {
			disconnected = append(disconnected, sessionID)
		},
	})

	sessID := "11111111-1111-4111-8111-111111111111"
	mgr.RequestConsent(sessID, "Sam Technician", "Acme Client")
	st := mgr.LocalIPCStatus()
	if !st.Configured {
		t.Fatal("expected Configured=true")
	}
	if st.PendingConsent == nil || st.PendingConsent.TechnicianName != "Sam Technician" || st.PendingConsent.ClientName != "Acme Client" {
		t.Fatalf("unexpected pending consent: %+v", st.PendingConsent)
	}

	ack, ipcErr := mgr.AcceptRemoteConsent(sessID)
	if ipcErr != nil || !ack.OK {
		t.Fatalf("AcceptRemoteConsent: ack=%+v err=%+v", ack, ipcErr)
	}
	st = mgr.LocalIPCStatus()
	if st.PendingConsent != nil || st.ActiveSession == nil || st.ActiveSession.SessionID != sessID {
		t.Fatalf("expected active session after accept: %+v", st)
	}

	ack, ipcErr = mgr.DisconnectRemoteSession()
	if ipcErr != nil || !ack.OK {
		t.Fatalf("DisconnectRemoteSession: ack=%+v err=%+v", ack, ipcErr)
	}
	if len(disconnected) != 1 || disconnected[0] != sessID {
		t.Fatalf("expected disconnect callback for %s, got %v", sessID, disconnected)
	}
	st = mgr.LocalIPCStatus()
	if st.ActiveSession != nil || st.PendingConsent != nil {
		t.Fatalf("expected cleared session state after disconnect: %+v", st)
	}
}

func TestDenyConsentInvokesDisconnect(t *testing.T) {
	t.Parallel()

	var disconnected string
	mgr := NewManager(Config{
		OnDisconnect: func(sessionID string) {
			disconnected = sessionID
		},
	})

	sessID := "22222222-2222-4222-8222-222222222222"
	mgr.RequestConsent(sessID, "Alex Support", "Northwind Ltd")
	ack, ipcErr := mgr.DenyRemoteConsent(sessID)
	if ipcErr != nil || !ack.OK {
		t.Fatalf("DenyRemoteConsent: ack=%+v err=%+v", ack, ipcErr)
	}
	if disconnected != sessID {
		t.Fatalf("expected disconnect callback for %s, got %q", sessID, disconnected)
	}
	if st := mgr.LocalIPCStatus(); st.PendingConsent != nil || st.ActiveSession != nil {
		t.Fatalf("expected cleared state after deny: %+v", st)
	}
}
