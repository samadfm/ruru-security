//go:build windows

// SPDX-License-Identifier: AGPL-3.0-only
package main

import (
	"strings"
	"testing"

	"github.com/ruru-security/ruru/internal/ipc"
)

func TestRemoteTrayConsentPromptAndHonestWording(t *testing.T) {
	t.Parallel()

	// Unconfigured message is plain and honest.
	msg := remoteUnconfiguredMessage()
	if !strings.Contains(strings.ToLower(msg), "no remote desktop relay is configured") {
		t.Fatalf("unexpected unconfigured message: %q", msg)
	}

	// Consent prompt includes both technician name and Client name.
	req := &ipc.RemoteConsentRequest{
		SessionID:      "11111111-1111-4111-8111-111111111111",
		TechnicianName: "Alex Support",
		ClientName:     "Northwind Ltd",
	}
	consentText := formatRemoteConsentMessage(req)
	if !strings.Contains(consentText, "Alex Support") || !strings.Contains(consentText, "Northwind Ltd") {
		t.Fatalf("consent dialog must show technician and Client name, got %q", consentText)
	}
	if !strings.Contains(consentText, "Accept") || !strings.Contains(consentText, "Deny") {
		t.Fatalf("consent dialog must mention Accept and Deny, got %q", consentText)
	}

	// Auto-prompt triggers once per session ID.
	st := ipc.SystemStatus{
		RemoteDesktop: &ipc.RemoteDesktopStatus{
			Configured:     true,
			RemoteID:       "123456789",
			PendingConsent: req,
		},
	}
	if !shouldPromptRemoteConsent(st, "") {
		t.Fatal("expected shouldPromptRemoteConsent=true for new session")
	}
	if shouldPromptRemoteConsent(st, req.SessionID) {
		t.Fatal("expected shouldPromptRemoteConsent=false for already prompted session")
	}

	// Active session banner mentions Disconnect now.
	activeText := formatRemoteActiveMessage(&ipc.RemoteActiveSession{
		SessionID:      req.SessionID,
		TechnicianName: "Alex Support",
		ClientName:     "Northwind Ltd",
	})
	if !strings.Contains(activeText, "Disconnect now") || !strings.Contains(activeText, "Alex Support") {
		t.Fatalf("unexpected active session message: %q", activeText)
	}
}
