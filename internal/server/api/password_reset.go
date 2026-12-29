// SPDX-License-Identifier: AGPL-3.0-only
package api

import (
	"context"
	"errors"
	"log"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/ruru-security/ruru/internal/server/auth"
)

// PasswordResetEmailSender delivers a single-use 15-minute password reset link over SMTP.
type PasswordResetEmailSender func(ctx context.Context, cfg SMTPSettings, password, toEmail, resetURL string, expiresAt time.Time) error

func (s *Server) isSMTPConfigured(ctx context.Context) bool {
	cfg, _, err := s.deps.Store.GetSMTPSettings(ctx)
	return err == nil && strings.TrimSpace(cfg.Host) != "" && strings.TrimSpace(cfg.FromAddress) != ""
}

func (s *Server) appendPasswordResetAudit(ctx context.Context, entry AuditEntry) error {
	wctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
	defer cancel()
	return s.deps.Store.AppendAudit(wctx, entry)
}

func (s *Server) handlePasswordResetRequest(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Email string `json:"email"`
	}
	if err := decodeJSONStrict(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	// Read SMTP settings once up front for every request so known and unknown
	// emails perform identical synchronous work.
	smtpCfg, smtpPass, smtpErr := s.deps.Store.GetSMTPSettings(r.Context())
	if smtpErr != nil || strings.TrimSpace(smtpCfg.Host) == "" || strings.TrimSpace(smtpCfg.FromAddress) == "" {
		writeJSON(w, http.StatusOK, map[string]any{
			"smtp_configured": false,
			"message":         "Email is not set up on this server. Ask your Ruru owner to reset your password.",
		})
		return
	}

	clientIP := s.clientIPForAudit(r)
	plainToken, adminID, storedEmail, exp, issued, err := s.deps.Auth.RequestPasswordReset(r.Context(), req.Email, clientIP)
	if err != nil {
		if errors.Is(err, auth.ErrRateLimited) {
			writeError(w, http.StatusTooManyRequests, "Too many reset requests. Please wait 15 minutes and try again.")
			return
		}
		writeError(w, http.StatusInternalServerError, "Could not process password reset request.")
		return
	}

	if issued && plainToken != "" {
		resetURL := strings.TrimRight(s.deps.CanonicalOrigin, "/") + "/#reset=" + url.QueryEscape(plainToken)
		if err := s.appendPasswordResetAudit(r.Context(), AuditEntry{
			Actor:  "anonymous",
			Action: "auth.password_reset_requested",
			Target: adminID,
			Details: map[string]string{
				"expires_at": exp.UTC().Format(time.RFC3339),
				"source_ip":  clientIP,
			},
			At: time.Now().UTC(),
		}); err != nil {
			log.Printf("audit: failed to record auth.password_reset_requested: %v", err)
		}
		if sender := s.deps.PasswordResetEmailSender; sender != nil {
			// Send asynchronously with a detached 30s timeout context so SMTP latency
			// never leaks whether the requested email exists.
			baseCtx := context.WithoutCancel(r.Context())
			go func(cfg SMTPSettings, pass, toEmail, link string, expiresAt time.Time) {
				sendCtx, cancel := context.WithTimeout(baseCtx, 30*time.Second)
				defer cancel()
				if err := sender(sendCtx, cfg, pass, toEmail, link, expiresAt); err != nil {
					log.Printf("mail: failed to send password reset email: %v", err)
				}
			}(smtpCfg, smtpPass, storedEmail, resetURL, exp)
		}
	}

	// Exact same answer whether the email exists or not (UX-STANDARD Accounts 3).
	writeJSON(w, http.StatusOK, map[string]any{
		"smtp_configured": true,
		"message":         "If an account with that email exists, a single use reset link has been sent. It expires in 15 minutes.",
	})
}

func (s *Server) handlePasswordResetComplete(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Token       string `json:"token"`
		NewPassword string `json:"new_password"`
	}
	if err := decodeJSONStrict(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	adminID, email, err := s.deps.Auth.CompletePasswordReset(r.Context(), req.Token, req.NewPassword)
	if err != nil {
		switch {
		case errors.Is(err, auth.ErrInvalidResetToken):
			writeError(w, http.StatusBadRequest, "This reset link is invalid or has expired. Request a new link and try again.")
		default:
			writeError(w, http.StatusBadRequest, err.Error())
		}
		return
	}
	now := time.Now().UTC()
	sourceIP := s.clientIPForAudit(r)
	if err := s.appendPasswordResetAudit(r.Context(), AuditEntry{
		Actor:  email,
		Action: "auth.password_reset_completed",
		Target: adminID,
		Details: map[string]string{
			"source_ip": sourceIP,
		},
		At: now,
	}); err != nil {
		log.Printf("audit: failed to record auth.password_reset_completed: %v", err)
	}
	if err := s.appendPasswordResetAudit(r.Context(), AuditEntry{
		Actor:  email,
		Action: "auth.sessions_revoked_all",
		Target: adminID,
		Details: map[string]string{
			"reason":    "password_reset",
			"source_ip": sourceIP,
		},
		At: now,
	}); err != nil {
		log.Printf("audit: failed to record auth.sessions_revoked_all: %v", err)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"message": "Your password has been updated. Sign in with your new password and your passkey or authenticator code.",
	})
}

func (s *Server) handleOwnerCreatePasswordReset(w http.ResponseWriter, r *http.Request) {
	_, adm, ok := auth.PrincipalFromContext(r.Context())
	if !ok || adm == nil || adm.Role != auth.RoleOwner {
		writeError(w, http.StatusForbidden, "Only the Ruru owner can create password reset links.")
		return
	}
	var body struct {
		StepUp *auth.ActionStepUpProof `json:"stepup,omitempty"`
	}
	if r.Body != nil && r.ContentLength != 0 {
		if err := decodeJSONStrict(r, &body); err != nil {
			writeError(w, http.StatusBadRequest, "invalid password reset payload")
			return
		}
	}
	targetID := strings.TrimSpace(r.PathValue("adminID"))
	target := stepUpOwnerPasswordResetV1{TargetAdminID: targetID}
	if !s.requireActionStepUp(w, r, StepUpActionOwnerPasswordReset, target, body.StepUp) {
		return
	}

	plainToken, targetEmail, exp, err := s.deps.Auth.OwnerCreatePasswordResetToken(r.Context(), target.TargetAdminID)
	if err != nil {
		switch {
		case errors.Is(err, auth.ErrAdminNotFound):
			writeError(w, http.StatusNotFound, "Administrator not found.")
		case errors.Is(err, auth.ErrForbidden):
			writeError(w, http.StatusForbidden, "Cannot create a reset link for a disabled administrator.")
		default:
			writeError(w, http.StatusBadRequest, err.Error())
		}
		return
	}

	// Audit before handing out the link; if the audit write fails, revoke the
	// un-audited token immediately and return 500 without exposing reset_url.
	if err := s.appendPasswordResetAudit(r.Context(), AuditEntry{
		Actor:  adm.Email,
		Action: "team.password_reset_link",
		Target: target.TargetAdminID,
		Details: map[string]string{
			"target_email": targetEmail,
			"expires_at":   exp.UTC().Format(time.RFC3339),
			"source_ip":    s.clientIPForAudit(r),
		},
		At: time.Now().UTC(),
	}); err != nil {
		s.deps.Auth.ClearPasswordResetTokens(target.TargetAdminID)
		log.Printf("audit: failed to record team.password_reset_link: %v", err)
		writeError(w, http.StatusInternalServerError, "Could not record audit entry.")
		return
	}

	resetURL := strings.TrimRight(s.deps.CanonicalOrigin, "/") + "/#reset=" + url.QueryEscape(plainToken)
	writeJSON(w, http.StatusCreated, map[string]any{
		"reset_url":  resetURL,
		"expires_at": exp.UTC().Format(time.RFC3339),
	})
}
