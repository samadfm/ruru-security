// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"context"
	"net/http"
	"strings"

	"github.com/jackc/pgx/v5"

	"github.com/ruru-security/ruru/internal/server/auth"
)

// Per Client feature switches. The installation flags decide which preview
// features are offered at all. A Client admin can then switch a feature off or
// on for their own Client. A Client can never get a feature that the
// installation does not offer, so these switches only ever narrow access.

// ClientFeatureKeys lists every switch a Client admin can change, in screen order.
var ClientFeatureKeys = []string{
	"vault", "remote_desktop", "rmm", "ransomware_restore",
	"software_install", "application_control", "bitlocker_control",
}

// ClientFeature is one row on the Client Features screen.
type ClientFeature struct {
	Key      string `json:"key"`
	Offered  bool   `json:"offered"`
	Enabled  bool   `json:"enabled"`
	Override *bool  `json:"override,omitempty"`
}

// ClientFeatureStore is implemented by stores that keep per Client switches.
type ClientFeatureStore interface {
	ListClientFeatureOverrides(ctx context.Context, tenantID string) (map[string]bool, error)
	SetClientFeatureOverride(ctx context.Context, tenantID, flag string, enabled bool, updatedBy string) error
}

func isClientFeatureKey(key string) bool {
	for _, k := range ClientFeatureKeys {
		if k == key {
			return true
		}
	}
	return false
}

// installationOffers reports whether the installation offers a feature at all.
// Features without an installation flag are always offered.
func installationOffers(flags FeatureFlags, key string) bool {
	switch key {
	case "vault":
		return flags.Vault
	case "ransomware_restore":
		return flags.RansomwareRestore
	case "software_install":
		return flags.SoftwareInstall
	case "application_control":
		return flags.ApplicationControl
	}
	return true
}

// effectiveClientFeatures merges the installation flags with the Client overrides.
func effectiveClientFeatures(flags FeatureFlags, overrides map[string]bool) []ClientFeature {
	out := make([]ClientFeature, 0, len(ClientFeatureKeys))
	for _, key := range ClientFeatureKeys {
		f := ClientFeature{Key: key, Offered: installationOffers(flags, key)}
		f.Enabled = f.Offered
		if v, ok := overrides[key]; ok {
			vv := v
			f.Override = &vv
			f.Enabled = f.Offered && v
		}
		out = append(out, f)
	}
	return out
}

// clientFeatureEnabled is the check that feature handlers call. It fails closed
// when the installation flags cannot be read. A store without per Client
// switches follows the installation default.
func (s *Server) clientFeatureEnabled(ctx context.Context, tenantID, key string) bool {
	flags, err := s.deps.Store.GetFeatureFlags(ctx)
	if err != nil {
		return false
	}
	if !installationOffers(flags, key) {
		return false
	}
	cs, ok := s.deps.Store.(ClientFeatureStore)
	if !ok {
		return true
	}
	overrides, err := cs.ListClientFeatureOverrides(ctx, tenantID)
	if err != nil {
		return false
	}
	if v, set := overrides[key]; set {
		return v
	}
	return true
}

func (s *Server) handleListClientFeatures(w http.ResponseWriter, r *http.Request) {
	clientID := strings.TrimSpace(r.PathValue("clientID"))
	flags, err := s.deps.Store.GetFeatureFlags(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to read features")
		return
	}
	overrides := map[string]bool{}
	if cs, ok := s.deps.Store.(ClientFeatureStore); ok {
		overrides, err = cs.ListClientFeatureOverrides(r.Context(), clientID)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "failed to read features")
			return
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"features": effectiveClientFeatures(flags, overrides)})
}

func (s *Server) handleSetClientFeature(w http.ResponseWriter, r *http.Request) {
	if !requireWriteRole(w, r) {
		return
	}
	_, adm, ok := auth.PrincipalFromContext(r.Context())
	if !ok || adm == nil {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	clientID := strings.TrimSpace(r.PathValue("clientID"))
	var req struct {
		Flag    string `json:"flag"`
		Enabled bool   `json:"enabled"`
	}
	if err := decodeJSONStrict(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid feature payload")
		return
	}
	if !isClientFeatureKey(req.Flag) {
		writeError(w, http.StatusBadRequest, "invalid feature")
		return
	}
	flags, err := s.deps.Store.GetFeatureFlags(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to read features")
		return
	}
	if req.Enabled && !installationOffers(flags, req.Flag) {
		writeError(w, http.StatusConflict, "this feature is not offered by the installation owner")
		return
	}
	cs, ok := s.deps.Store.(ClientFeatureStore)
	if !ok {
		writeError(w, http.StatusNotImplemented, "per Client features are not available on this store")
		return
	}
	if err := cs.SetClientFeatureOverride(r.Context(), clientID, req.Flag, req.Enabled, adm.ID); err != nil {
		writeError(w, http.StatusInternalServerError, "failed to save feature")
		return
	}
	_ = s.deps.Store.AppendAudit(r.Context(), AuditEntry{
		ClientID: clientID,
		Actor:    adm.ID,
		Action:   "client.feature_changed",
		Target:   req.Flag,
		Details:  map[string]string{"flag": req.Flag, "enabled": boolString(req.Enabled)},
	})
	overrides, err := cs.ListClientFeatureOverrides(r.Context(), clientID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to read features")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"features": effectiveClientFeatures(flags, overrides)})
}

func boolString(b bool) string {
	if b {
		return "true"
	}
	return "false"
}

// ListClientFeatureOverrides returns the saved switches of one Client.
func (s *PgStore) ListClientFeatureOverrides(ctx context.Context, tenantID string) (map[string]bool, error) {
	out := map[string]bool{}
	err := s.in(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT flag, enabled FROM client_feature_overrides WHERE tenant_id = $1::uuid`, tenantID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var flag string
			var enabled bool
			if err := rows.Scan(&flag, &enabled); err != nil {
				return err
			}
			out[flag] = enabled
		}
		return rows.Err()
	})
	return out, err
}

// SetClientFeatureOverride saves one switch of one Client.
func (s *PgStore) SetClientFeatureOverride(ctx context.Context, tenantID, flag string, enabled bool, updatedBy string) error {
	return s.in(ctx, tenantID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			INSERT INTO client_feature_overrides (tenant_id, flag, enabled, updated_by, updated_at)
			VALUES ($1::uuid, $2, $3, $4, now())
			ON CONFLICT (tenant_id, flag)
			DO UPDATE SET enabled = EXCLUDED.enabled, updated_by = EXCLUDED.updated_by, updated_at = now()`,
			tenantID, flag, enabled, nullableUUID(updatedBy))
		return err
	})
}
