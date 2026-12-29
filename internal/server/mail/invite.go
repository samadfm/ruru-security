// SPDX-License-Identifier: AGPL-3.0-only
package mail

import (
	"bytes"
	"context"
	"fmt"
	"html/template"
	"strings"
	"time"
)

var inviteHTMLTmpl = template.Must(template.New("admin_invite").Parse(`<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><title>You have been invited to {{.InstallationName}}</title></head>
<body style="font-family:system-ui,-apple-system,Segoe UI,sans-serif;color:#111827;background:#f8fafc;padding:24px;">
  <div style="max-width:600px;margin:0 auto;background:#ffffff;border:1px solid #e2e8f0;border-radius:10px;padding:24px;">
    <h1 style="margin:0 0 12px 0;font-size:20px;">Invitation to {{.InstallationName}}</h1>
    <p style="margin:0 0 12px 0;color:#334155;">You have been invited as <strong>{{.Role}}</strong> on {{.InstallationName}}.</p>
    <p style="margin:0 0 16px 0;color:#334155;">This single-use link expires at <strong>{{.ExpiresAt}}</strong>. Multi-factor authentication (passkey or authenticator app) is required when activating your account.</p>
    <p style="margin:0 0 16px 0;"><a href="{{.InviteURL}}" style="display:inline-block;background:#1d6f7a;color:#ffffff;padding:10px 18px;border-radius:6px;text-decoration:none;font-weight:600;">Accept Invitation</a></p>
    <p style="margin:0;color:#64748b;font-size:12px;">If you did not expect this invitation, you can safely ignore this message.</p>
  </div>
</body>
</html>`))

// SendInviteEmail sends a single-use administrator or Client user invitation
// from the installation SMTP server over mandatory TLS (Stage 2.3 / W2.d).
func SendInviteEmail(ctx context.Context, cfg SMTPConfig, installName, toEmail, role, inviteURL string, expiresAt time.Time) error {
	cleanInstall := SanitizeHeader(installName)
	if cleanInstall == "" {
		cleanInstall = "Ruru"
	}
	cleanRole := SanitizeHeader(role)
	cleanURL := SanitizeHeader(inviteURL)
	if !strings.HasPrefix(cleanURL, "https://") && !strings.HasPrefix(cleanURL, "http://") {
		return ErrInvalidConfig
	}
	expStr := expiresAt.UTC().Format("2006-01-02 15:04 UTC")
	subject := fmt.Sprintf("[%s] You have been invited (%s)", cleanInstall, cleanRole)
	textBody := fmt.Sprintf(
		"You have been invited to %s as %s.\n\nAccept your single-use invitation (expires %s):\n%s\n\nMulti-factor authentication is required on first sign in.\n",
		cleanInstall, cleanRole, expStr, cleanURL,
	)

	var htmlBuf bytes.Buffer
	if err := inviteHTMLTmpl.Execute(&htmlBuf, struct {
		InstallationName string
		Role             string
		InviteURL        string
		ExpiresAt        string
	}{
		InstallationName: cleanInstall,
		Role:             cleanRole,
		InviteURL:        cleanURL,
		ExpiresAt:        expStr,
	}); err != nil {
		return fmt.Errorf("mail: render invite HTML: %w", err)
	}

	return Send(ctx, cfg, Message{
		To:      toEmail,
		Subject: subject,
		Text:    textBody,
		HTML:    htmlBuf.String(),
	})
}
