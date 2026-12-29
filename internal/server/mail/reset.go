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

var passwordResetHTMLTmpl = template.Must(template.New("password_reset").Parse(`<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><title>Reset your password on {{.InstallationName}}</title></head>
<body style="font-family:system-ui,-apple-system,Segoe UI,sans-serif;color:#111827;background:#f8fafc;padding:24px;">
  <div style="max-width:600px;margin:0 auto;background:#ffffff;border:1px solid #e2e8f0;border-radius:10px;padding:24px;">
    <h1 style="margin:0 0 12px 0;font-size:20px;">Reset your password</h1>
    <p style="margin:0 0 12px 0;color:#334155;">A password reset was requested for your account on {{.InstallationName}}.</p>
    <p style="margin:0 0 16px 0;color:#334155;">This single use link expires in 15 minutes (at <strong>{{.ExpiresAt}}</strong>). Your passkey or authenticator app code will still be required when you sign in.</p>
    <p style="margin:0 0 16px 0;"><a href="{{.ResetURL}}" style="display:inline-block;background:#1d6f7a;color:#ffffff;padding:10px 18px;border-radius:6px;text-decoration:none;font-weight:600;">Choose a new password</a></p>
    <p style="margin:0;color:#64748b;font-size:12px;">If you did not request this reset, you can ignore this message and your password will stay unchanged.</p>
  </div>
</body>
</html>`))

// SendPasswordResetEmail sends a single-use 15-minute password reset link.
func SendPasswordResetEmail(ctx context.Context, cfg SMTPConfig, installName, toEmail, resetURL string, expiresAt time.Time) error {
	cleanInstall := SanitizeHeader(installName)
	if cleanInstall == "" {
		cleanInstall = "Ruru"
	}
	cleanURL := SanitizeHeader(resetURL)
	if !strings.HasPrefix(cleanURL, "https://") && !strings.HasPrefix(cleanURL, "http://") {
		return ErrInvalidConfig
	}
	expStr := expiresAt.UTC().Format("2006-01-02 15:04 UTC")
	subject := fmt.Sprintf("[%s] Reset your password", cleanInstall)
	textBody := fmt.Sprintf(
		"A password reset was requested for your account on %s.\n\nChoose a new password using this single use link (expires %s):\n%s\n\nYour passkey or authenticator app code will still be required when you sign in.\n",
		cleanInstall, expStr, cleanURL,
	)

	var htmlBuf bytes.Buffer
	if err := passwordResetHTMLTmpl.Execute(&htmlBuf, struct {
		InstallationName string
		ResetURL         string
		ExpiresAt        string
	}{
		InstallationName: cleanInstall,
		ResetURL:         cleanURL,
		ExpiresAt:        expStr,
	}); err != nil {
		return fmt.Errorf("mail: render password reset HTML: %w", err)
	}

	return Send(ctx, cfg, Message{
		To:      toEmail,
		Subject: subject,
		Text:    textBody,
		HTML:    htmlBuf.String(),
	})
}
