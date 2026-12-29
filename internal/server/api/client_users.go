// SPDX-License-Identifier: AGPL-3.0-only
package api

import (
	"errors"
	"log/slog"
	"net/http"

	"github.com/ruru-security/ruru/internal/server/auth"
)

func (s *Server) handleListClientUsers(w http.ResponseWriter, r *http.Request) {
	_, adm, ok := auth.PrincipalFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	clientID := r.PathValue("clientID")
	users, invites, err := s.deps.Auth.ListClientUsers(r.Context(), adm.ID, clientID)
	if err != nil {
		if errors.Is(err, auth.ErrForbidden) {
			writeError(w, http.StatusForbidden, "permission denied")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to list client users")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"users":   users,
		"invites": invites,
	})
}

func (s *Server) handleCreateClientUser(w http.ResponseWriter, r *http.Request) {
	_, adm, ok := auth.PrincipalFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	clientID := r.PathValue("clientID")
	var body struct {
		Email         string                  `json:"email"`
		DisplayName   string                  `json:"display_name"`
		Role          string                  `json:"role"`
		ConsoleAccess *bool                   `json:"console_access,omitempty"`
		Password      string                  `json:"password,omitempty"`
		StepUp        *auth.ActionStepUpProof `json:"stepup,omitempty"`
	}
	if err := decodeJSONStrict(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid client user payload")
		return
	}
	consoleAccess := true
	if body.ConsoleAccess != nil {
		consoleAccess = *body.ConsoleAccess
	}
	target := canonicalInviteTarget(body.Email, body.Role, []string{clientID}, &consoleAccess)
	if !s.requireActionStepUp(w, r, StepUpActionTeamInvite, target, body.StepUp) {
		return
	}
	created, err := s.deps.Auth.CreateClientUser(
		r.Context(), adm.ID, clientID, target.Email,
		body.DisplayName, auth.Role(target.Role), *target.ConsoleAccess, body.Password,
	)
	if err != nil {
		switch {
		case errors.Is(err, auth.ErrForbidden):
			writeError(w, http.StatusForbidden, err.Error())
		case errors.Is(err, auth.ErrEmailAlreadyExists):
			writeError(w, http.StatusConflict, err.Error())
		case errors.Is(err, auth.ErrPasswordTooShort),
			errors.Is(err, auth.ErrPasswordTooLong),
			errors.Is(err, auth.ErrPasswordBreached),
			errors.Is(err, auth.ErrPasswordPwned):
			writeError(w, http.StatusBadRequest, err.Error())
		default:
			slog.Error("failed to create client user", "client_id", clientID, "error", err)
			writeError(w, http.StatusInternalServerError, "failed to process request")
		}
		return
	}
	// Recording which admin created which client user in which client is
	// traceable in the audit log. A failed audit write must not hide the
	// failure: log it and continue.
	if err := s.deps.Store.AppendAudit(r.Context(), AuditEntry{
		ClientID: clientID,
		Actor:    adm.ID,
		Action:   "team.client_user_created",
		Target:   created.ID,
		Details: map[string]string{
			"user_id":   created.ID,
			"email":     target.Email,
			"role":      target.Role,
			"client_id": clientID,
		},
	}); err != nil {
		slog.Warn("failed to record team.client_user_created audit", "client_id", clientID, "user_id", created.ID, "actor", adm.ID, "error", err)
	}
	writeJSON(w, http.StatusCreated, map[string]any{
		"user": created,
	})
}

func (s *Server) handleUpdateClientUserRole(w http.ResponseWriter, r *http.Request) {
	_, adm, ok := auth.PrincipalFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	clientID := r.PathValue("clientID")
	userID := r.PathValue("userID")
	var body struct {
		Role   string                  `json:"role"`
		StepUp *auth.ActionStepUpProof `json:"stepup,omitempty"`
	}
	if err := decodeJSONStrict(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid role change payload")
		return
	}
	target := canonicalRoleTarget(userID, body.Role, []string{clientID})
	if !s.requireActionStepUp(w, r, StepUpActionTeamRoleChange, target, body.StepUp) {
		return
	}
	if err := s.deps.Auth.UpdateClientUserRole(r.Context(), adm.ID, clientID, target.TargetAdminID, auth.Role(target.Role)); err != nil {
		switch {
		case errors.Is(err, auth.ErrForbidden):
			writeError(w, http.StatusForbidden, err.Error())
		case errors.Is(err, auth.ErrAdminNotFound):
			writeError(w, http.StatusNotFound, "user not found")
		default:
			slog.Error("failed to update client user role", "client_id", clientID, "user_id", userID, "error", err)
			writeError(w, http.StatusInternalServerError, "failed to process request")
		}
		return
	}
	// Recording which admin changed which client user's role in which client is
	// traceable in the audit log. A failed audit write must not hide the
	// failure: log it and continue.
	if err := s.deps.Store.AppendAudit(r.Context(), AuditEntry{
		ClientID: clientID,
		Actor:    adm.ID,
		Action:   "team.client_user_role_changed",
		Target:   target.TargetAdminID,
		Details: map[string]string{
			"user_id":   target.TargetAdminID,
			"role":      target.Role,
			"client_id": clientID,
		},
	}); err != nil {
		slog.Warn("failed to record team.client_user_role_changed audit", "client_id", clientID, "user_id", target.TargetAdminID, "actor", adm.ID, "error", err)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"user_id":   target.TargetAdminID,
		"client_id": clientID,
		"role":      target.Role,
	})
}

func (s *Server) handleDisableClientUser(w http.ResponseWriter, r *http.Request) {
	_, adm, ok := auth.PrincipalFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	clientID := r.PathValue("clientID")
	userID := r.PathValue("userID")
	var body struct {
		StepUp *auth.ActionStepUpProof `json:"stepup,omitempty"`
	}
	if r.Body != nil && r.ContentLength != 0 {
		if err := decodeJSONStrict(r, &body); err != nil {
			writeError(w, http.StatusBadRequest, "invalid disable payload")
			return
		}
	}
	target := stepUpDisableAdminV1{TargetAdminID: userID}
	if !s.requireActionStepUp(w, r, StepUpActionTeamDisableAdmin, target, body.StepUp) {
		return
	}
	if err := s.deps.Auth.DisableClientUser(r.Context(), adm.ID, clientID, target.TargetAdminID); err != nil {
		switch {
		case errors.Is(err, auth.ErrForbidden):
			writeError(w, http.StatusForbidden, err.Error())
		case errors.Is(err, auth.ErrAdminNotFound):
			writeError(w, http.StatusNotFound, "user not found")
		default:
			slog.Error("failed to disable client user", "client_id", clientID, "user_id", userID, "error", err)
			writeError(w, http.StatusInternalServerError, "failed to process request")
		}
		return
	}
	// Removing a team member narrows access to the client. Record which admin
	// removed which member from which client so the removal is traceable in
	// the audit log. A failed audit write must not hide the failure: log it
	// and continue.
	if err := s.deps.Store.AppendAudit(r.Context(), AuditEntry{
		ClientID: clientID,
		Actor:    adm.ID,
		Action:   "team.member_removed",
		Target:   target.TargetAdminID,
		Details: map[string]string{
			"user_id":   target.TargetAdminID,
			"client_id": clientID,
		},
	}); err != nil {
		slog.Warn("failed to record team.member_removed audit", "client_id", clientID, "user_id", target.TargetAdminID, "actor", adm.ID, "error", err)
	}
	writeJSON(w, http.StatusOK, map[string]any{"disabled": true})
}
