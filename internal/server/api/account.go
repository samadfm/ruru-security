// SPDX-License-Identifier: AGPL-3.0-only
package api

import (
	"encoding/base64"
	"errors"
	"net/http"
	"strings"

	"github.com/ruru-security/ruru/internal/approval"
	"github.com/ruru-security/ruru/internal/server/auth"
)

// My Account security endpoints (B-001): password (Argon2id + server pepper),
// additional passkeys (Windows Hello, phone, hardware key), credential removal
// (never the last credential), and Owner recovery code count + regeneration.

func (s *Server) handleGetAccountSecurity(w http.ResponseWriter, r *http.Request) {
	_, adm, ok := auth.PrincipalFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	summary, err := s.deps.Auth.GetAccountSecurity(r.Context(), adm.ID)
	if err != nil {
		writeError(w, http.StatusForbidden, "unable to load account security")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"security": summary,
		"sessions": s.deps.Auth.ListSessionsContext(r.Context(), adm.ID),
	})
}

// rotateSessionOnAuthChange rotates both the __Host- session cookie and the
// per-session CSRF token on every authentication state transition (A5),
// deleting the old session row and setting X-Ruru-CSRF + JSON fields.
func (s *Server) rotateSessionOnAuthChange(w http.ResponseWriter, r *http.Request, adminID, oldSessionID string, resp map[string]any) {
	oldCookieVal := ""
	if c, cErr := r.Cookie(auth.SessionCookieName); cErr == nil {
		oldCookieVal = c.Value
	}
	newCookie, newSess, rotErr := s.deps.Auth.RotateSession(r.Context(), adminID, oldSessionID, oldCookieVal, r.RemoteAddr, false)
	if rotErr != nil {
		return
	}
	newCSRF := auth.CSRFTokenForSession(newSess)
	http.SetCookie(w, auth.BuildSessionCookie(newCookie))
	w.Header().Set(auth.CSRFHeaderName, newCSRF)
	resp["session_id"] = newSess.ID
	resp["expires_at"] = newSess.ExpiresAt
	resp["csrf_token"] = newCSRF
}

func (s *Server) handleAccountSetPassword(w http.ResponseWriter, r *http.Request) {
	sess, adm, ok := auth.PrincipalFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	var body struct {
		NewPassword string                  `json:"new_password"`
		StepUp      *auth.ActionStepUpProof `json:"stepup,omitempty"`
	}
	if err := decodeJSONStrict(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid password payload")
		return
	}
	target := stepUpAccountAdminV1{AdminID: adm.ID}
	if !s.requireActionStepUp(w, r, StepUpActionSetPassword, target, body.StepUp) {
		return
	}
	if err := s.deps.Auth.SetOrChangePassword(r.Context(), target.AdminID, body.NewPassword); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	resp := map[string]any{"password_set": true}
	s.rotateSessionOnAuthChange(w, r, target.AdminID, sess.ID, resp)
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleAccountPasskeyBegin(w http.ResponseWriter, r *http.Request) {
	_, adm, ok := auth.PrincipalFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	chID, ch, email, displayName, err := s.deps.Auth.BeginAddPasskey(r.Context(), adm.ID, r.RemoteAddr)
	if err != nil {
		if errors.Is(err, auth.ErrRateLimited) {
			writeError(w, http.StatusTooManyRequests, "too many attempts")
			return
		}
		writeError(w, http.StatusForbidden, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"challenge_id": chID,
		"challenge":    base64.RawURLEncoding.EncodeToString(ch),
		"email":        email,
		"display_name": displayName,
	})
}

func (s *Server) handleAccountPasskeyComplete(w http.ResponseWriter, r *http.Request) {
	sess, adm, ok := auth.PrincipalFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	var body struct {
		ChallengeID  string                `json:"challenge_id"`
		Registration approval.Registration `json:"registration"`
	}
	if err := decodeJSONStrict(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid passkey registration payload")
		return
	}
	added, err := s.deps.Auth.CompleteAddPasskey(r.Context(), adm.ID, body.ChallengeID, body.Registration)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	resp := map[string]any{"passkey": added}
	s.rotateSessionOnAuthChange(w, r, adm.ID, sess.ID, resp)
	writeJSON(w, http.StatusCreated, resp)
}

func (s *Server) handleAccountRemovePasskey(w http.ResponseWriter, r *http.Request) {
	sess, adm, ok := auth.PrincipalFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	var body struct {
		StepUp *auth.ActionStepUpProof `json:"stepup,omitempty"`
	}
	if r.Body != nil && r.ContentLength != 0 {
		if err := decodeJSONStrict(r, &body); err != nil {
			writeError(w, http.StatusBadRequest, "invalid remove credential payload")
			return
		}
	}
	credB64 := strings.TrimSpace(r.PathValue("credID"))
	credBytes, err := base64.RawURLEncoding.DecodeString(credB64)
	if err != nil || len(credBytes) == 0 {
		writeError(w, http.StatusBadRequest, "invalid credential id")
		return
	}
	target := stepUpRemoveCredentialV1{
		AdminID:      adm.ID,
		Kind:         "passkey",
		CredentialID: credB64,
	}
	if !s.requireActionStepUp(w, r, StepUpActionRemoveCredential, target, body.StepUp) {
		return
	}
	if err := s.deps.Auth.RemovePasskey(r.Context(), target.AdminID, credBytes); err != nil {
		if errors.Is(err, auth.ErrLastCredential) {
			writeError(w, http.StatusConflict, err.Error())
			return
		}
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	resp := map[string]any{"removed": true}
	s.rotateSessionOnAuthChange(w, r, target.AdminID, sess.ID, resp)
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleAccountDisableTOTP(w http.ResponseWriter, r *http.Request) {
	sess, adm, ok := auth.PrincipalFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	var body struct {
		StepUp *auth.ActionStepUpProof `json:"stepup,omitempty"`
	}
	if r.Body != nil && r.ContentLength != 0 {
		if err := decodeJSONStrict(r, &body); err != nil {
			writeError(w, http.StatusBadRequest, "invalid disable TOTP payload")
			return
		}
	}
	target := stepUpRemoveCredentialV1{
		AdminID: adm.ID,
		Kind:    "totp",
	}
	if !s.requireActionStepUp(w, r, StepUpActionRemoveCredential, target, body.StepUp) {
		return
	}
	if err := s.deps.Auth.DisableTOTP(r.Context(), target.AdminID); err != nil {
		if errors.Is(err, auth.ErrLastCredential) {
			writeError(w, http.StatusConflict, err.Error())
			return
		}
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	resp := map[string]any{"totp_enabled": false}
	s.rotateSessionOnAuthChange(w, r, target.AdminID, sess.ID, resp)
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleAccountRegenerateRecoveryCodes(w http.ResponseWriter, r *http.Request) {
	sess, adm, ok := auth.PrincipalFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	if adm.Role != auth.RoleOwner {
		writeError(w, http.StatusForbidden, "only the installation Owner has recovery codes")
		return
	}
	var body struct {
		StepUp *auth.ActionStepUpProof `json:"stepup,omitempty"`
	}
	if r.Body != nil && r.ContentLength != 0 {
		if err := decodeJSONStrict(r, &body); err != nil {
			writeError(w, http.StatusBadRequest, "invalid regenerate recovery codes payload")
			return
		}
	}
	target := stepUpAccountAdminV1{AdminID: adm.ID}
	if !s.requireActionStepUp(w, r, StepUpActionRegenRecovery, target, body.StepUp) {
		return
	}
	codes, err := s.deps.Auth.RegenerateRecoveryCodes(r.Context(), target.AdminID)
	if err != nil {
		writeError(w, http.StatusForbidden, err.Error())
		return
	}
	resp := map[string]any{
		"recovery_codes": codes,
		"remaining":      len(codes),
	}
	s.rotateSessionOnAuthChange(w, r, target.AdminID, sess.ID, resp)
	writeJSON(w, http.StatusOK, resp)
}

// Pre-auth Owner recovery code routes so the Sign In page offers Passkey,
// Password + TOTP, AND Recovery Code (B-001).

func (s *Server) handleOwnerRecoveryBegin(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Email string `json:"email"`
	}
	if err := decodeJSONStrict(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "valid email required")
		return
	}
	chID, ch, err := s.deps.Auth.BeginPasskeyRegistration(r.Context(), body.Email, r.RemoteAddr)
	if err != nil {
		if errors.Is(err, auth.ErrRateLimited) {
			writeError(w, http.StatusTooManyRequests, "too many attempts")
			return
		}
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"challenge_id": chID,
		"challenge":    base64.RawURLEncoding.EncodeToString(ch),
	})
}

func (s *Server) handleOwnerRecoveryComplete(w http.ResponseWriter, r *http.Request) {
	var body struct {
		ChallengeID  string                `json:"challenge_id"`
		Email        string                `json:"email"`
		RecoveryCode string                `json:"recovery_code"`
		Registration approval.Registration `json:"registration"`
	}
	if err := decodeJSONStrict(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid recovery payload")
		return
	}
	adm, err := s.deps.Auth.RecoverOwnerWithCode(r.Context(), body.ChallengeID, body.Email, body.RecoveryCode, r.RemoteAddr, body.Registration)
	if err != nil {
		if errors.Is(err, auth.ErrRateLimited) {
			writeError(w, http.StatusTooManyRequests, "too many attempts")
			return
		}
		writeError(w, http.StatusUnauthorized, "invalid recovery code or passkey registration")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"recovered": true,
		"email":     adm.Email,
	})
}
