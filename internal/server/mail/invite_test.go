// SPDX-License-Identifier: AGPL-3.0-only
package mail

import (
	"context"
	"strings"
	"testing"
	"time"
)

func TestBuildMIMEStripsHeaderInjectionInInviteFields(t *testing.T) {
	t.Parallel()

	raw, err := BuildMIME(
		"Evil\r\nBcc: attacker@evil.example\r\nName",
		"alerts@msp.co.nz",
		Message{
			To:      "user@client.co.nz",
			Subject: "[Ruru]\r\nBcc: spy@evil.example\nInvite",
			Text:    "Hello",
		},
	)
	if err != nil {
		t.Fatalf("BuildMIME: %v", err)
	}
	msg := string(raw)
	if strings.Contains(msg, "\r\nBcc:") || strings.Contains(msg, "\nBcc:") {
		t.Fatalf("SMTP header injection was not stripped:\n%s", msg)
	}

	// Non-HTTP(S) invite URLs are rejected before connecting.
	err = SendInviteEmail(context.Background(), SMTPConfig{
		Host:        "smtp.example.com",
		Port:        587,
		TLSMode:     TLSModeSTARTTLS,
		FromAddress: "alerts@msp.co.nz",
	}, "Ruru", "user@client.co.nz", "viewer", "javascript:alert(1)", time.Now().Add(48*time.Hour))
	if err == nil {
		t.Fatal("expected javascript: invite URL to be rejected")
	}
}
