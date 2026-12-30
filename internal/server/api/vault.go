// SPDX-License-Identifier: AGPL-3.0-only
package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/ruru-security/ruru/internal/server/auth"
)

const (
	argon2MinMemory     = 64 * 1024 * 1024
	argon2MinIterations = 3
	argon2RequiredAlgo  = "argon2id"
	aadVersionCurrent   = 2
)

var requiredArgon2Keys = []string{"algorithm", "memory", "iterations", "parallelism", "salt_len", "key_len"}

func validateArgon2Params(argon2Params json.RawMessage) error {
	if len(argon2Params) == 0 {
		return errors.New("argon2_params required")
	}
	var params map[string]any
	if err := json.Unmarshal(argon2Params, &params); err != nil {
		return errors.New("argon2_params must be valid JSON")
	}
	for _, key := range requiredArgon2Keys {
		if _, ok := params[key]; !ok {
			return errors.New("argon2_params missing required key: " + key)
		}
	}
	algo, ok := params["algorithm"].(string)
	if !ok || algo != argon2RequiredAlgo {
		return errors.New("argon2 algorithm must be argon2id")
	}
	mem, ok := params["memory"].(float64)
	if !ok || mem < argon2MinMemory {
		return errors.New("argon2 memory below minimum (64 MiB)")
	}
	iter, ok := params["iterations"].(float64)
	if !ok || iter < argon2MinIterations {
		return errors.New("argon2 iterations below minimum (3)")
	}
	return nil
}

func validateAADFormat(aadVersion int, clientID string, itemID string, fieldName string) error {
	if aadVersion != aadVersionCurrent {
		return errors.New("AAD version must be 2 (tenant_id:client_id:item_id:field_name)")
	}
	if _, err := uuid.Parse(itemID); err != nil {
		return errors.New("invalid item_id in AAD")
	}
	if clientID != "" {
		if _, err := uuid.Parse(clientID); err != nil {
			return errors.New("invalid client_id in AAD")
		}
	}
	if fieldName == "" {
		return errors.New("field_name required in AAD")
	}
	return nil
}

// ApiVaultHeadersResponse combines personal and client vault headers
type ApiVaultHeadersResponse struct {
	Personal []PersonalVaultHeader `json:"personal"`
	Client   []ClientVaultHeader   `json:"client"`
}

// ApiVaultItem represents the API response for a vault item.
type ApiVaultItem struct {
	ID            string  `json:"id"`
	TenantID      string  `json:"tenant_id"`
	ClientID      string  `json:"client_id"` // empty for personal items
	VaultHeaderID string  `json:"vault_header_id"`
	UserID        string  `json:"user_id"`
	Type          string  `json:"type"`
	Ciphertext    []byte  `json:"ciphertext"`
	Nonce         []byte  `json:"nonce"`
	WrappedKey    []byte  `json:"wrapped_key"`
	AADVersion    int     `json:"aad_version"`
	SyncVersion   int64   `json:"sync_version"`
	DeletedAt     *string `json:"deleted_at,omitempty"`
	CreatedAt     string  `json:"created_at"`
	UpdatedAt     string  `json:"updated_at"`
}

// ApiVaultSyncRequest represents the sync request payload.
type ApiVaultSyncRequest struct {
	VaultHeaderID  string               `json:"vault_header_id"`
	VaultType      string               `json:"vault_type"` // "personal" or "client"
	SinceVersion   int64                `json:"since_version"`
	Items          []ApiVaultItem       `json:"items,omitempty"`
	PersonalHeader *PersonalVaultHeader `json:"personal_header,omitempty"`
	ClientHeader   *ClientVaultHeader   `json:"client_header,omitempty"`
}

// ApiVaultSyncResponse represents the sync response payload.
type ApiVaultSyncResponse struct {
	Items          []ApiVaultItem       `json:"items"`
	PersonalHeader *PersonalVaultHeader `json:"personal_header,omitempty"`
	ClientHeader   *ClientVaultHeader   `json:"client_header,omitempty"`
	ServerVersion  int64                `json:"server_version"`
}

// ApiCreatePersonalVaultRequest represents the create personal vault request.
type ApiCreatePersonalVaultRequest struct {
	DeviceKeyID          string          `json:"device_key_id"`
	Argon2Params         json.RawMessage `json:"argon2_params"`
	MasterKeySalt        []byte          `json:"master_key_salt"`
	RecoverySalt         []byte          `json:"recovery_salt"`
	VEKNonce             []byte          `json:"vek_nonce"`
	WrappedVEK           []byte          `json:"wrapped_vek"`
	RecoveryWrappedVEK   []byte          `json:"recovery_wrapped_vek,omitempty"`
	WrappedX25519PrivKey []byte          `json:"wrapped_x25519_privkey,omitempty"`
	X25519WrapNonce      []byte          `json:"x25519_wrap_nonce,omitempty"`
}

// ApiCreateClientVaultRequest represents the create client vault request.
type ApiCreateClientVaultRequest struct {
	ClientID    string          `json:"client_id"`
	CVKNonce    []byte          `json:"cvk_nonce"`
	WrappedCVK  []byte          `json:"wrapped_cvk"`  // CVK wrapped for creator
	WrappedCVKs json.RawMessage `json:"wrapped_cvks"` // member_user_id -> {wrapped_cvk, nonce}
}

// ApiCreateVaultHeaderRequest represents the unified create vault header request.
// vault_type determines whether a personal or client vault is created.
type ApiCreateVaultHeaderRequest struct {
	VaultType            string          `json:"vault_type"` // "personal" or "client"
	ClientID             string          `json:"client_id,omitempty"`
	DeviceKeyID          string          `json:"device_key_id,omitempty"`
	Argon2Params         json.RawMessage `json:"argon2_params,omitempty"`
	MasterKeySalt        []byte          `json:"master_key_salt,omitempty"`
	RecoverySalt         []byte          `json:"recovery_salt,omitempty"`
	VEKNonce             []byte          `json:"vek_nonce,omitempty"`
	WrappedVEK           []byte          `json:"wrapped_vek,omitempty"`
	RecoveryWrappedVEK   []byte          `json:"recovery_wrapped_vek,omitempty"`
	WrappedX25519PrivKey []byte          `json:"wrapped_x25519_privkey,omitempty"`
	X25519WrapNonce      []byte          `json:"x25519_wrap_nonce,omitempty"`
	CVKNonce             []byte          `json:"cvk_nonce,omitempty"`
	WrappedCVK           []byte          `json:"wrapped_cvk,omitempty"`
	WrappedCVKs          json.RawMessage `json:"wrapped_cvks,omitempty"`
}

// ApiRecoveryAuditRequest represents the recovery audit request.
type ApiRecoveryAuditRequest struct {
	VaultHeaderID string `json:"vault_header_id"`
	VaultType     string `json:"vault_type"` // "personal" or "client"
}

// ApiRotateVaultKeysRequest represents the full vault key rotation request.
type ApiRotateVaultKeysRequest struct {
	VaultHeaderID           string         `json:"vault_header_id"`
	VaultType               string         `json:"vault_type"` // "personal" only for now
	NewMasterKeySalt        []byte         `json:"new_master_key_salt"`
	NewRecoverySalt         []byte         `json:"new_recovery_salt"`
	NewVEKNonce             []byte         `json:"new_vek_nonce"`
	NewWrappedVEK           []byte         `json:"new_wrapped_vek"`
	NewRecoveryWrappedVEK   []byte         `json:"new_recovery_wrapped_vek,omitempty"`
	NewWrappedX25519PrivKey []byte         `json:"new_wrapped_x25519_privkey,omitempty"`
	NewX25519WrapNonce      []byte         `json:"new_x25519_wrap_nonce,omitempty"`
	NewX25519PubKey         []byte         `json:"new_x25519_pubkey"` // new public key for server storage
	ReencryptedItems        []ApiVaultItem `json:"reencrypted_items"` // all items re-encrypted with new VEK
}

// ApiRotateClientVaultCVKRequest represents the Client vault CVK rotation request.
type ApiRotateClientVaultCVKRequest struct {
	ClientVaultID    string          `json:"client_vault_id"`
	NewCVKNonce      []byte          `json:"new_cvk_nonce"`
	NewWrappedCVK    []byte          `json:"new_wrapped_cvk"`   // CVK wrapped for creator
	NewWrappedCVKs   json.RawMessage `json:"new_wrapped_cvks"`  // member_user_id -> {wrapped_cvk, nonce}
	ReencryptedItems []ApiVaultItem  `json:"reencrypted_items"` // all items re-encrypted with new CVK
}

// ApiRotateClientVaultCVKResponse represents the CVK rotation response.
type ApiRotateClientVaultCVKResponse struct {
	ClientVaultHeader *ClientVaultHeader `json:"client_vault_header"`
	Items             []ApiVaultItem     `json:"items"`
	ServerVersion     int64              `json:"server_version"`
}

// ApiClientVaultMember represents a Client vault member in API responses.
type ApiClientVaultMember struct {
	ID            string  `json:"id"`
	TenantID      string  `json:"tenant_id"`
	ClientVaultID string  `json:"client_vault_id"`
	UserID        string  `json:"user_id"`
	X25519PubKey  []byte  `json:"x25519_pubkey"`
	AddedBy       string  `json:"added_by"`
	AddedAt       string  `json:"added_at"`
	RemovedAt     *string `json:"removed_at,omitempty"`
	RemovedBy     string  `json:"removed_by,omitempty"`
}

// ApiListClientVaultMembersResponse represents the list members response.
type ApiListClientVaultMembersResponse struct {
	Members []ApiClientVaultMember `json:"members"`
}

// ApiAddClientVaultMemberRequest represents the add member request.
type ApiAddClientVaultMemberRequest struct {
	UserID       string `json:"user_id"`
	X25519PubKey []byte `json:"x25519_pubkey"`
	WrappedCVK   []byte `json:"wrapped_cvk"`
	CVKWrapNonce []byte `json:"cvk_wrap_nonce"`
}

// ApiAddClientVaultMemberResponse represents the add member response.
type ApiAddClientVaultMemberResponse struct {
	Member *ApiClientVaultMember `json:"member"`
}

// ApiRotateClientVaultCVKWithMembersRequest represents the Client vault CVK rotation
// request with explicit member list (used when removing a member).
type ApiRotateClientVaultCVKWithMembersRequest struct {
	ClientVaultID    string          `json:"client_vault_id"`
	NewCVKNonce      []byte          `json:"new_cvk_nonce"`
	NewWrappedCVK    []byte          `json:"new_wrapped_cvk"`   // CVK wrapped for creator
	NewWrappedCVKs   json.RawMessage `json:"new_wrapped_cvks"`  // member_user_id -> {wrapped_cvk, nonce}
	ReencryptedItems []ApiVaultItem  `json:"reencrypted_items"` // all items re-encrypted with new CVK
	RemovedUserID    string          `json:"removed_user_id"`   // user ID of removed member
}

func toApiPersonalVaultHeader(h PersonalVaultHeader) PersonalVaultHeader {
	return PersonalVaultHeader{
		ID:                   h.ID,
		TenantID:             h.TenantID,
		UserID:               h.UserID,
		DeviceKeyID:          h.DeviceKeyID,
		Argon2Params:         h.Argon2Params,
		MasterKeySalt:        h.MasterKeySalt,
		RecoverySalt:         h.RecoverySalt,
		VEKNonce:             h.VEKNonce,
		WrappedVEK:           h.WrappedVEK,
		RecoveryWrappedVEK:   h.RecoveryWrappedVEK,
		WrappedX25519PrivKey: h.WrappedX25519PrivKey,
		X25519WrapNonce:      h.X25519WrapNonce,
		SyncVersion:          h.SyncVersion,
		ItemCount:            h.ItemCount,
		CreatedAt:            h.CreatedAt.UTC(),
		UpdatedAt:            h.UpdatedAt.UTC(),
	}
}

func toApiClientVaultHeader(h ClientVaultHeader) ClientVaultHeader {
	return ClientVaultHeader{
		ID:          h.ID,
		TenantID:    h.TenantID,
		ClientID:    h.ClientID,
		CVKNonce:    h.CVKNonce,
		WrappedCVK:  h.WrappedCVK,
		WrappedCVKs: h.WrappedCVKs,
		SyncVersion: h.SyncVersion,
		CreatedAt:   h.CreatedAt.UTC(),
		UpdatedAt:   h.UpdatedAt.UTC(),
	}
}

func toApiVaultItem(item VaultItem) ApiVaultItem {
	var deletedAt *string
	if item.DeletedAt != nil {
		s := item.DeletedAt.UTC().Format(time.RFC3339)
		deletedAt = &s
	}
	return ApiVaultItem{
		ID:            item.ID,
		TenantID:      item.TenantID,
		ClientID:      item.ClientID,
		VaultHeaderID: item.VaultHeaderID,
		UserID:        item.UserID,
		Type:          item.Type,
		Ciphertext:    item.Ciphertext,
		Nonce:         item.Nonce,
		WrappedKey:    item.WrappedKey,
		AADVersion:    item.AADVersion,
		SyncVersion:   item.SyncVersion,
		DeletedAt:     deletedAt,
		CreatedAt:     item.CreatedAt.UTC().Format(time.RFC3339),
		UpdatedAt:     item.UpdatedAt.UTC().Format(time.RFC3339),
	}
}

func (s *Server) listVaultHeaders(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	_, adm, ok := auth.PrincipalFromContext(ctx)
	if !ok {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	userID := adm.ID

	personalHeaders, err := s.deps.Store.ListAllPersonalVaultHeaders(ctx, userID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "database error")
		return
	}

	// Get client vault headers for all accessible tenants
	var apiClient []ClientVaultHeader
	var tenantIDs []string
	// Owners and MSP admins have cross-tenant access
	if adm.Role == auth.RoleOwner || adm.Role == auth.RoleMSPAdmin {
		// List all client tenants
		tenants, err := s.deps.Store.ListClients(ctx)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "database error")
			return
		}
		for _, t := range tenants {
			tenantIDs = append(tenantIDs, t.ID)
		}
	} else {
		tenantIDs = adm.AccessibleTenantIDs()
	}

	for _, tenantID := range tenantIDs {
		if !s.clientFeatureEnabled(ctx, tenantID, "vault") {
			continue
		}
		clientHeaders, err := s.deps.Store.ListClientVaultHeaders(ctx, tenantID)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "database error")
			return
		}
		for _, h := range clientHeaders {
			apiClient = append(apiClient, toApiClientVaultHeader(h))
		}
	}

	var apiPersonal []PersonalVaultHeader
	for _, h := range personalHeaders {
		if !s.clientFeatureEnabled(ctx, h.TenantID, "vault") {
			continue
		}
		apiPersonal = append(apiPersonal, toApiPersonalVaultHeader(h))
	}

	writeJSON(w, http.StatusOK, ApiVaultHeadersResponse{
		Personal: apiPersonal,
		Client:   apiClient,
	})
}

func (s *Server) createVaultHeader(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	_, adm, ok := auth.PrincipalFromContext(ctx)
	if !ok {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	userID := adm.ID

	var req ApiCreateVaultHeaderRequest
	if err := decodeJSONStrict(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON")
		return
	}

	if req.VaultType == "" {
		writeError(w, http.StatusBadRequest, "vault_type required (personal or client)")
		return
	}

	if req.VaultType == "personal" {
		tenantID := ""
		if len(adm.TenantIDs) > 0 {
			tenantID = adm.TenantIDs[0]
		} else if adm.Role == auth.RoleOwner || adm.Role == auth.RoleMSPAdmin {
			tenants, err := s.deps.Store.ListClients(ctx)
			if err != nil {
				writeError(w, http.StatusInternalServerError, "database error")
				return
			}
			if len(tenants) > 0 {
				tenantID = tenants[0].ID
			}
		}
		if tenantID == "" {
			writeError(w, http.StatusForbidden, "no tenant access for personal vault")
			return
		}
		if req.DeviceKeyID == "" {
			writeError(w, http.StatusBadRequest, "device_key_id required")
			return
		}
		if len(req.MasterKeySalt) != 32 {
			writeError(w, http.StatusBadRequest, "master_key_salt must be 32 bytes")
			return
		}
		if len(req.RecoverySalt) != 32 {
			writeError(w, http.StatusBadRequest, "recovery_salt must be 32 bytes")
			return
		}
		if len(req.VEKNonce) != 24 {
			writeError(w, http.StatusBadRequest, "vek_nonce must be 24 bytes")
			return
		}
		if len(req.WrappedVEK) < 48 || len(req.WrappedVEK) > 256 {
			writeError(w, http.StatusBadRequest, "wrapped_vek invalid length")
			return
		}
		if len(req.RecoveryWrappedVEK) > 0 && (len(req.RecoveryWrappedVEK) < 48 || len(req.RecoveryWrappedVEK) > 256) {
			writeError(w, http.StatusBadRequest, "recovery_wrapped_vek invalid length")
			return
		}
		if len(req.WrappedX25519PrivKey) > 0 && (len(req.WrappedX25519PrivKey) < 48 || len(req.WrappedX25519PrivKey) > 256) {
			writeError(w, http.StatusBadRequest, "wrapped_x25519_privkey invalid length")
			return
		}
		if len(req.X25519WrapNonce) > 0 && len(req.X25519WrapNonce) != 24 {
			writeError(w, http.StatusBadRequest, "x25519_wrap_nonce must be 24 bytes")
			return
		}
		if err := validateArgon2Params(req.Argon2Params); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}

		if !s.clientFeatureEnabled(ctx, tenantID, "vault") {
			writeError(w, http.StatusNotFound, "not found")
			return
		}

		h := PersonalVaultHeader{
			ID:                   uuid.New().String(),
			TenantID:             tenantID,
			UserID:               userID,
			DeviceKeyID:          req.DeviceKeyID,
			Argon2Params:         req.Argon2Params,
			MasterKeySalt:        req.MasterKeySalt,
			RecoverySalt:         req.RecoverySalt,
			VEKNonce:             req.VEKNonce,
			WrappedVEK:           req.WrappedVEK,
			RecoveryWrappedVEK:   req.RecoveryWrappedVEK,
			WrappedX25519PrivKey: req.WrappedX25519PrivKey,
			X25519WrapNonce:      req.X25519WrapNonce,
			SyncVersion:          0,
			CreatedAt:            time.Now().UTC(),
			UpdatedAt:            time.Now().UTC(),
		}

		created, err := s.deps.Store.CreatePersonalVaultHeader(ctx, h)
		if err != nil {
			if errors.Is(err, ErrConflict) {
				writeError(w, http.StatusConflict, "personal vault already exists for this device")
				return
			}
			writeError(w, http.StatusInternalServerError, "database error")
			return
		}

		_ = s.deps.Store.AppendAudit(ctx, AuditEntry{
			ClientID: created.TenantID,
			Actor:    userID,
			Action:   "vault.personal.create",
			Target:   created.ID,
			Details:  map[string]string{"device_key_id": req.DeviceKeyID},
			At:       time.Now().UTC(),
		})

		writeJSON(w, http.StatusCreated, toApiPersonalVaultHeader(created))
		return
	}

	if req.VaultType == "client" {
		if req.ClientID == "" {
			writeError(w, http.StatusBadRequest, "client_id required for client vault")
			return
		}
		if _, err := uuid.Parse(req.ClientID); err != nil {
			writeError(w, http.StatusBadRequest, "invalid client_id")
			return
		}

		_, err := s.deps.Store.GetClient(ctx, req.ClientID)
		if err != nil {
			if errors.Is(err, ErrNotFound) {
				writeError(w, http.StatusNotFound, "client not found")
				return
			}
			writeError(w, http.StatusInternalServerError, "database error")
			return
		}
		if !adm.CanWriteTenant(req.ClientID) {
			writeError(w, http.StatusForbidden, "insufficient role to create client vault")
			return
		}
		if !s.clientFeatureEnabled(ctx, req.ClientID, "vault") {
			writeError(w, http.StatusNotFound, "not found")
			return
		}

		if len(req.CVKNonce) != 24 {
			writeError(w, http.StatusBadRequest, "cvk_nonce must be 24 bytes")
			return
		}
		if len(req.WrappedCVK) < 48 || len(req.WrappedCVK) > 256 {
			writeError(w, http.StatusBadRequest, "wrapped_cvk invalid length")
			return
		}

		var wrappedCVKsMap map[string]json.RawMessage
		if err := json.Unmarshal(req.WrappedCVKs, &wrappedCVKsMap); err != nil {
			writeError(w, http.StatusBadRequest, "wrapped_cvks must be valid JSON object")
			return
		}
		for memberID, wrappedCVKRaw := range wrappedCVKsMap {
			if _, err := uuid.Parse(memberID); err != nil {
				writeError(w, http.StatusBadRequest, "invalid member_user_id in wrapped_cvks")
				return
			}
			var cvkEntry struct {
				WrappedCVK []byte `json:"wrapped_cvk"`
				Nonce      []byte `json:"nonce"`
			}
			if err := json.Unmarshal(wrappedCVKRaw, &cvkEntry); err != nil {
				writeError(w, http.StatusBadRequest, "wrapped_cvks entry must have wrapped_cvk and nonce")
				return
			}
			if len(cvkEntry.WrappedCVK) < 48 || len(cvkEntry.WrappedCVK) > 256 {
				writeError(w, http.StatusBadRequest, "wrapped_cvk invalid length for member "+memberID)
				return
			}
			if len(cvkEntry.Nonce) != 24 {
				writeError(w, http.StatusBadRequest, "nonce must be 24 bytes for member "+memberID)
				return
			}
		}

		h := ClientVaultHeader{
			ID:          uuid.New().String(),
			TenantID:    req.ClientID,
			ClientID:    req.ClientID,
			CVKNonce:    req.CVKNonce,
			WrappedCVK:  req.WrappedCVK,
			WrappedCVKs: req.WrappedCVKs,
			SyncVersion: 0,
			CreatedAt:   time.Now().UTC(),
			UpdatedAt:   time.Now().UTC(),
		}

		created, err := s.deps.Store.CreateClientVaultHeader(ctx, h)
		if err != nil {
			if errors.Is(err, ErrConflict) {
				writeError(w, http.StatusConflict, "client vault already exists")
				return
			}
			writeError(w, http.StatusInternalServerError, "database error")
			return
		}

		_ = s.deps.Store.AppendAudit(ctx, AuditEntry{
			ClientID: created.ClientID,
			Actor:    userID,
			Action:   "vault.client.create",
			Target:   created.ID,
			Details:  map[string]string{"client_id": req.ClientID},
			At:       time.Now().UTC(),
		})

		writeJSON(w, http.StatusCreated, toApiClientVaultHeader(created))
		return
	}

	writeError(w, http.StatusBadRequest, "vault_type must be 'personal' or 'client'")
}

func (s *Server) getVaultHeader(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	_, adm, ok := auth.PrincipalFromContext(ctx)
	if !ok {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	userID := adm.ID

	idStr := strings.TrimSpace(r.PathValue("id"))
	if _, err := uuid.Parse(idStr); err != nil {
		writeError(w, http.StatusBadRequest, "invalid vault header ID")
		return
	}

	// Try personal vault first (user owns it)
	h, err := s.getPersonalVaultHeaderIfEnabled(ctx, userID, idStr)
	if err == nil {
		writeJSON(w, http.StatusOK, toApiPersonalVaultHeader(h))
		return
	}
	if err != nil && !errors.Is(err, ErrNotFound) {
		writeError(w, http.StatusInternalServerError, "database error")
		return
	}

	// Try client vault (user has access)
	ch, err := s.checkClientVaultAccess(ctx, adm, idStr, userID)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			writeError(w, http.StatusNotFound, "vault header not found")
		} else {
			writeError(w, http.StatusInternalServerError, "database error")
		}
		return
	}
	writeJSON(w, http.StatusOK, toApiClientVaultHeader(ch))
}

func (s *Server) createPersonalVaultHeader(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	_, adm, ok := auth.PrincipalFromContext(ctx)
	if !ok {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	userID := adm.ID

	var req ApiCreatePersonalVaultRequest
	if err := decodeJSONStrict(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON")
		return
	}

	if len(adm.TenantIDs) == 0 {
		writeError(w, http.StatusForbidden, "no tenant access for personal vault")
		return
	}
	if req.DeviceKeyID == "" {
		writeError(w, http.StatusBadRequest, "device_key_id required")
		return
	}
	if len(req.MasterKeySalt) != 32 {
		writeError(w, http.StatusBadRequest, "master_key_salt must be 32 bytes")
		return
	}
	if len(req.RecoverySalt) != 32 {
		writeError(w, http.StatusBadRequest, "recovery_salt must be 32 bytes")
		return
	}
	if len(req.VEKNonce) != 24 {
		writeError(w, http.StatusBadRequest, "vek_nonce must be 24 bytes")
		return
	}
	if len(req.WrappedVEK) < 48 || len(req.WrappedVEK) > 256 {
		writeError(w, http.StatusBadRequest, "wrapped_vek invalid length")
		return
	}
	if len(req.RecoveryWrappedVEK) > 0 && (len(req.RecoveryWrappedVEK) < 48 || len(req.RecoveryWrappedVEK) > 256) {
		writeError(w, http.StatusBadRequest, "recovery_wrapped_vek invalid length")
		return
	}
	if len(req.WrappedX25519PrivKey) > 0 && (len(req.WrappedX25519PrivKey) < 48 || len(req.WrappedX25519PrivKey) > 256) {
		writeError(w, http.StatusBadRequest, "wrapped_x25519_privkey invalid length")
		return
	}
	if len(req.X25519WrapNonce) > 0 && len(req.X25519WrapNonce) != 24 {
		writeError(w, http.StatusBadRequest, "x25519_wrap_nonce must be 24 bytes")
		return
	}

	if err := validateArgon2Params(req.Argon2Params); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	tenantID := adm.TenantIDs[0]
	if !s.clientFeatureEnabled(ctx, tenantID, "vault") {
		writeError(w, http.StatusNotFound, "not found")
		return
	}

	h := PersonalVaultHeader{
		ID:                   uuid.New().String(),
		TenantID:             tenantID,
		UserID:               userID,
		DeviceKeyID:          req.DeviceKeyID,
		Argon2Params:         req.Argon2Params,
		MasterKeySalt:        req.MasterKeySalt,
		RecoverySalt:         req.RecoverySalt,
		VEKNonce:             req.VEKNonce,
		WrappedVEK:           req.WrappedVEK,
		RecoveryWrappedVEK:   req.RecoveryWrappedVEK,
		WrappedX25519PrivKey: req.WrappedX25519PrivKey,
		X25519WrapNonce:      req.X25519WrapNonce,
		SyncVersion:          0,
		CreatedAt:            time.Now().UTC(),
		UpdatedAt:            time.Now().UTC(),
	}

	created, err := s.deps.Store.CreatePersonalVaultHeader(ctx, h)
	if err != nil {
		if errors.Is(err, ErrConflict) {
			writeError(w, http.StatusConflict, "personal vault already exists for this device")
			return
		}
		writeError(w, http.StatusInternalServerError, "database error")
		return
	}

	_ = s.deps.Store.AppendAudit(ctx, AuditEntry{
		ClientID: created.TenantID,
		Actor:    userID,
		Action:   "vault.personal.create",
		Target:   created.ID,
		Details:  map[string]string{"device_key_id": req.DeviceKeyID},
		At:       time.Now().UTC(),
	})

	writeJSON(w, http.StatusCreated, toApiPersonalVaultHeader(created))
}

func (s *Server) createClientVaultHeader(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	_, adm, ok := auth.PrincipalFromContext(ctx)
	if !ok {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	userID := adm.ID

	var req ApiCreateClientVaultRequest
	if err := decodeJSONStrict(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON")
		return
	}

	if req.ClientID == "" {
		writeError(w, http.StatusBadRequest, "client_id required for client vault")
		return
	}
	if _, err := uuid.Parse(req.ClientID); err != nil {
		writeError(w, http.StatusBadRequest, "invalid client_id")
		return
	}

	_, err := s.deps.Store.GetClient(ctx, req.ClientID)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			writeError(w, http.StatusNotFound, "client not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "database error")
		return
	}
	if !adm.CanWriteTenant(req.ClientID) {
		writeError(w, http.StatusForbidden, "insufficient role to create client vault")
		return
	}
	if !s.clientFeatureEnabled(ctx, req.ClientID, "vault") {
		writeError(w, http.StatusNotFound, "not found")
		return
	}

	if len(req.CVKNonce) != 24 {
		writeError(w, http.StatusBadRequest, "cvk_nonce must be 24 bytes")
		return
	}
	if len(req.WrappedCVK) < 48 || len(req.WrappedCVK) > 256 {
		writeError(w, http.StatusBadRequest, "wrapped_cvk invalid length")
		return
	}

	// Validate wrapped_cvks structure
	var wrappedCVKsMap map[string]json.RawMessage
	if err := json.Unmarshal(req.WrappedCVKs, &wrappedCVKsMap); err != nil {
		writeError(w, http.StatusBadRequest, "wrapped_cvks must be valid JSON object")
		return
	}
	for memberID, wrappedCVKRaw := range wrappedCVKsMap {
		if _, err := uuid.Parse(memberID); err != nil {
			writeError(w, http.StatusBadRequest, "invalid member_user_id in wrapped_cvks")
			return
		}
		var cvkEntry struct {
			WrappedCVK []byte `json:"wrapped_cvk"`
			Nonce      []byte `json:"nonce"`
		}
		if err := json.Unmarshal(wrappedCVKRaw, &cvkEntry); err != nil {
			writeError(w, http.StatusBadRequest, "wrapped_cvks entry must have wrapped_cvk and nonce")
			return
		}
		if len(cvkEntry.WrappedCVK) < 48 || len(cvkEntry.WrappedCVK) > 256 {
			writeError(w, http.StatusBadRequest, "wrapped_cvk invalid length for member "+memberID)
			return
		}
		if len(cvkEntry.Nonce) != 24 {
			writeError(w, http.StatusBadRequest, "nonce must be 24 bytes for member "+memberID)
			return
		}
	}

	h := ClientVaultHeader{
		ID:          uuid.New().String(),
		TenantID:    req.ClientID, // Client vault tenant_id = client_id
		ClientID:    req.ClientID,
		CVKNonce:    req.CVKNonce,
		WrappedCVK:  req.WrappedCVK,
		WrappedCVKs: req.WrappedCVKs,
		SyncVersion: 0,
		CreatedAt:   time.Now().UTC(),
		UpdatedAt:   time.Now().UTC(),
	}

	created, err := s.deps.Store.CreateClientVaultHeader(ctx, h)
	if err != nil {
		if errors.Is(err, ErrConflict) {
			writeError(w, http.StatusConflict, "client vault already exists")
			return
		}
		writeError(w, http.StatusInternalServerError, "database error")
		return
	}

	_ = s.deps.Store.AppendAudit(ctx, AuditEntry{
		ClientID: created.ClientID,
		Actor:    userID,
		Action:   "vault.client.create",
		Target:   created.ID,
		Details:  map[string]string{"client_id": req.ClientID},
		At:       time.Now().UTC(),
	})

	writeJSON(w, http.StatusCreated, toApiClientVaultHeader(created))
}

func (s *Server) getPersonalVaultHeader(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	_, adm, ok := auth.PrincipalFromContext(ctx)
	if !ok {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	userID := adm.ID

	idStr := strings.TrimSpace(r.PathValue("id"))
	if _, err := uuid.Parse(idStr); err != nil {
		writeError(w, http.StatusBadRequest, "invalid vault header ID")
		return
	}

	h, err := s.getPersonalVaultHeaderIfEnabled(ctx, userID, idStr)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			writeError(w, http.StatusNotFound, "personal vault header not found")
		} else {
			writeError(w, http.StatusInternalServerError, "database error")
		}
		return
	}

	writeJSON(w, http.StatusOK, toApiPersonalVaultHeader(h))
}

func (s *Server) getPersonalVaultHeaderIfEnabled(ctx context.Context, userID, headerID string) (PersonalVaultHeader, error) {
	h, err := s.deps.Store.GetPersonalVaultHeaderByID(ctx, userID, headerID)
	if err != nil {
		return PersonalVaultHeader{}, err
	}
	if !s.clientFeatureEnabled(ctx, h.TenantID, "vault") {
		return PersonalVaultHeader{}, ErrNotFound
	}
	return h, nil
}

// checkClientVaultAccess verifies that the caller is an active member of the client vault,
// or has MSP/admin write access to the client's tenant, and that the Client has vault enabled.
func (s *Server) checkClientVaultAccess(ctx context.Context, adm *auth.Admin, clientVaultID, userID string) (ClientVaultHeader, error) {
	h, err := s.deps.Store.GetClientVaultHeaderByID(ctx, userID, clientVaultID)
	if err != nil {
		return ClientVaultHeader{}, err
	}
	if !s.clientFeatureEnabled(ctx, h.TenantID, "vault") {
		return ClientVaultHeader{}, ErrNotFound
	}

	// MSP/admin with write access to the client tenant can always access
	if adm.CanWriteTenant(h.ClientID) {
		return h, nil
	}

	// Check if user is an active member of this client vault
	member, err := s.deps.Store.GetClientVaultMember(ctx, h.TenantID, clientVaultID, userID)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return ClientVaultHeader{}, ErrNotFound
		}
		return ClientVaultHeader{}, err
	}
	if member.RemovedAt != nil {
		return ClientVaultHeader{}, ErrNotFound
	}

	return h, nil
}

func (s *Server) getClientVaultHeader(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	_, adm, ok := auth.PrincipalFromContext(ctx)
	if !ok {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	userID := adm.ID

	idStr := strings.TrimSpace(r.PathValue("id"))
	if _, err := uuid.Parse(idStr); err != nil {
		writeError(w, http.StatusBadRequest, "invalid vault header ID")
		return
	}

	h, err := s.checkClientVaultAccess(ctx, adm, idStr, userID)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			writeError(w, http.StatusNotFound, "client vault header not found")
		} else {
			writeError(w, http.StatusInternalServerError, "database error")
		}
		return
	}

	writeJSON(w, http.StatusOK, toApiClientVaultHeader(h))
}

func (s *Server) listVaultItems(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	_, adm, ok := auth.PrincipalFromContext(ctx)
	if !ok {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	userID := adm.ID

	vaultHeaderIDStr := r.URL.Query().Get("vault_header_id")
	if vaultHeaderIDStr == "" {
		writeError(w, http.StatusBadRequest, "vault_header_id required")
		return
	}
	if _, err := uuid.Parse(vaultHeaderIDStr); err != nil {
		writeError(w, http.StatusBadRequest, "invalid vault_header_id")
		return
	}

	vaultType := r.URL.Query().Get("vault_type")
	if vaultType != "personal" && vaultType != "client" {
		writeError(w, http.StatusBadRequest, "vault_type must be 'personal' or 'client'")
		return
	}

	includeDeleted := strings.EqualFold(strings.TrimSpace(r.URL.Query().Get("include_deleted")), "true")

	var items []VaultItem
	if vaultType == "personal" {
		h, err := s.getPersonalVaultHeaderIfEnabled(ctx, userID, vaultHeaderIDStr)
		if err != nil {
			if errors.Is(err, ErrNotFound) {
				writeError(w, http.StatusNotFound, "personal vault header not found")
			} else {
				writeError(w, http.StatusInternalServerError, "database error")
			}
			return
		}
		items, err = s.deps.Store.ListVaultItemsAll(ctx, h.TenantID, vaultHeaderIDStr, userID, includeDeleted)
		if err != nil {
			if errors.Is(err, ErrNotFound) {
				writeError(w, http.StatusForbidden, "access denied")
			} else {
				writeError(w, http.StatusInternalServerError, "database error")
			}
			return
		}
	} else {
		h, err := s.checkClientVaultAccess(ctx, adm, vaultHeaderIDStr, userID)
		if err != nil {
			if errors.Is(err, ErrNotFound) {
				writeError(w, http.StatusNotFound, "client vault header not found")
			} else {
				writeError(w, http.StatusInternalServerError, "database error")
			}
			return
		}
		items, err = s.deps.Store.ListVaultItemsAll(ctx, h.TenantID, vaultHeaderIDStr, userID, includeDeleted)
		if err != nil {
			if errors.Is(err, ErrNotFound) {
				writeError(w, http.StatusForbidden, "access denied")
			} else {
				writeError(w, http.StatusInternalServerError, "database error")
			}
			return
		}
	}

	var apiItems []ApiVaultItem
	for _, item := range items {
		apiItems = append(apiItems, toApiVaultItem(item))
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": apiItems})
}

func (s *Server) createVaultItem(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	_, adm, ok := auth.PrincipalFromContext(ctx)
	if !ok {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	userID := adm.ID

	var item VaultItem
	if err := decodeJSONStrict(r, &item); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON")
		return
	}

	if item.VaultHeaderID == "" {
		writeError(w, http.StatusBadRequest, "vault_header_id required")
		return
	}
	if item.Type == "" {
		writeError(w, http.StatusBadRequest, "type required")
		return
	}
	if len(item.Ciphertext) > 65536 {
		writeError(w, http.StatusBadRequest, "ciphertext too large (max 64 KiB)")
		return
	}
	if len(item.Nonce) != 24 {
		writeError(w, http.StatusBadRequest, "nonce must be 24 bytes")
		return
	}
	if len(item.WrappedKey) < 48 || len(item.WrappedKey) > 256 {
		writeError(w, http.StatusBadRequest, "wrapped_key invalid length")
		return
	}
	if item.AADVersion != aadVersionCurrent {
		writeError(w, http.StatusBadRequest, "AAD version must be 2 (tenant_id:client_id:item_id:field_name)")
		return
	}
	if err := validateAADFormat(item.AADVersion, item.ClientID, item.ID, "item"); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	// Verify vault header exists and user has access
	var hdr interface{}
	var err error
	if item.ClientID == "" {
		hdr, err = s.getPersonalVaultHeaderIfEnabled(ctx, userID, item.VaultHeaderID)
	} else {
		h, err := s.checkClientVaultAccess(ctx, adm, item.VaultHeaderID, userID)
		if err != nil {
			if errors.Is(err, ErrNotFound) {
				writeError(w, http.StatusNotFound, "vault header not found")
			} else {
				writeError(w, http.StatusInternalServerError, "database error")
			}
			return
		}
		hdr = h
	}
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			writeError(w, http.StatusNotFound, "vault header not found")
		} else {
			writeError(w, http.StatusInternalServerError, "database error")
		}
		return
	}

	item.ID = uuid.New().String()
	item.TenantID = getTenantIDFromHeader(hdr)
	item.UserID = userID
	item.SyncVersion = 0
	item.CreatedAt = time.Now().UTC()
	item.UpdatedAt = item.CreatedAt

	created, err := s.deps.Store.CreateVaultItem(ctx, item.TenantID, item)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "database error")
		return
	}

	_ = s.deps.Store.AppendAudit(ctx, AuditEntry{
		ClientID: created.TenantID,
		Actor:    userID,
		Action:   "vault.item.create",
		Target:   created.ID,
		Details:  map[string]string{"vault_header_id": created.VaultHeaderID, "type": created.Type, "vault_type": item.ClientID},
		At:       time.Now().UTC(),
	})

	writeJSON(w, http.StatusCreated, toApiVaultItem(created))
}

func getTenantIDFromHeader(hdr interface{}) string {
	switch h := hdr.(type) {
	case PersonalVaultHeader:
		return h.TenantID
	case ClientVaultHeader:
		return h.TenantID
	default:
		return ""
	}
}

func (s *Server) updateVaultItem(w http.ResponseWriter, r *http.Request) {
	writeError(w, http.StatusNotImplemented, "use vault sync for updates")
}

func (s *Server) deleteVaultItem(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	_, adm, ok := auth.PrincipalFromContext(ctx)
	if !ok {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	userID := adm.ID

	itemID := strings.TrimSpace(r.PathValue("id"))
	if _, err := uuid.Parse(itemID); err != nil {
		writeError(w, http.StatusBadRequest, "invalid item ID")
		return
	}

	vaultHeaderID := strings.TrimSpace(r.URL.Query().Get("vault_header_id"))
	if _, err := uuid.Parse(vaultHeaderID); err != nil {
		writeError(w, http.StatusBadRequest, "invalid vault_header_id")
		return
	}
	vaultType := strings.TrimSpace(r.URL.Query().Get("vault_type"))
	if vaultType != "personal" && vaultType != "client" {
		writeError(w, http.StatusBadRequest, "vault_type must be 'personal' or 'client'")
		return
	}
	permanent := strings.EqualFold(strings.TrimSpace(r.URL.Query().Get("permanent")), "true")

	var tenantID string
	if vaultType == "personal" {
		h, err := s.getPersonalVaultHeaderIfEnabled(ctx, userID, vaultHeaderID)
		if err != nil {
			if errors.Is(err, ErrNotFound) {
				writeError(w, http.StatusNotFound, "vault header not found")
			} else {
				writeError(w, http.StatusInternalServerError, "database error")
			}
			return
		}
		tenantID = h.TenantID
	} else {
		h, err := s.checkClientVaultAccess(ctx, adm, vaultHeaderID, userID)
		if err != nil {
			if errors.Is(err, ErrNotFound) {
				writeError(w, http.StatusNotFound, "vault header not found")
			} else {
				writeError(w, http.StatusInternalServerError, "database error")
			}
			return
		}
		tenantID = h.TenantID
	}

	if permanent {
		if err := s.deps.Store.PurgeVaultItem(ctx, tenantID, vaultHeaderID, itemID, userID, vaultType); err != nil {
			if errors.Is(err, ErrNotFound) {
				writeError(w, http.StatusNotFound, "trashed item not found")
				return
			}
			writeError(w, http.StatusInternalServerError, "database error")
			return
		}
		if err := s.deps.Store.AppendAudit(ctx, AuditEntry{
			ClientID: tenantID,
			Actor:    userID,
			Action:   "vault.item.purge",
			Target:   itemID,
			Details:  map[string]string{"vault_header_id": vaultHeaderID, "vault_type": vaultType},
			At:       time.Now().UTC(),
		}); err != nil {
			writeError(w, http.StatusInternalServerError, "audit error")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"deleted": true, "permanent": true, "id": itemID})
		return
	}

	deleted, err := s.deps.Store.DeleteVaultItem(ctx, tenantID, vaultHeaderID, itemID, userID)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			writeError(w, http.StatusNotFound, "vault item not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "database error")
		return
	}
	if err := s.deps.Store.AppendAudit(ctx, AuditEntry{
		ClientID: tenantID,
		Actor:    userID,
		Action:   "vault.item.delete",
		Target:   itemID,
		Details:  map[string]string{"vault_header_id": vaultHeaderID, "vault_type": vaultType},
		At:       time.Now().UTC(),
	}); err != nil {
		writeError(w, http.StatusInternalServerError, "audit error")
		return
	}
	writeJSON(w, http.StatusOK, toApiVaultItem(deleted))
}

// ApiVaultPlainExportAuthorizeRequest requests passkey step-up authorization for
// a client-side plaintext vault export. The server never receives plaintext items.
type ApiVaultPlainExportAuthorizeRequest struct {
	VaultHeaderID string                  `json:"vault_header_id"`
	VaultType     string                  `json:"vault_type"` // "personal" or "client"
	StepUp        *auth.ActionStepUpProof `json:"stepup,omitempty"`
}

func (s *Server) authorizeVaultPlainExport(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	_, adm, ok := auth.PrincipalFromContext(ctx)
	if !ok {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	userID := adm.ID

	var req ApiVaultPlainExportAuthorizeRequest
	if err := decodeJSONStrict(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	if _, err := uuid.Parse(req.VaultHeaderID); err != nil {
		writeError(w, http.StatusBadRequest, "invalid vault_header_id")
		return
	}
	if req.VaultType != "personal" && req.VaultType != "client" {
		writeError(w, http.StatusBadRequest, "vault_type must be 'personal' or 'client'")
		return
	}

	var tenantID string
	if req.VaultType == "personal" {
		h, err := s.getPersonalVaultHeaderIfEnabled(ctx, userID, req.VaultHeaderID)
		if err != nil {
			if errors.Is(err, ErrNotFound) {
				writeError(w, http.StatusNotFound, "vault header not found")
			} else {
				writeError(w, http.StatusInternalServerError, "database error")
			}
			return
		}
		tenantID = h.TenantID
	} else {
		h, err := s.checkClientVaultAccess(ctx, adm, req.VaultHeaderID, userID)
		if err != nil {
			if errors.Is(err, ErrNotFound) {
				writeError(w, http.StatusNotFound, "vault header not found")
			} else {
				writeError(w, http.StatusInternalServerError, "database error")
			}
			return
		}
		tenantID = h.TenantID
	}

	target := stepUpVaultPlainExportV1{
		VaultHeaderID: req.VaultHeaderID,
	}
	if !s.requireActionStepUp(w, r, StepUpActionVaultPlainExport, target, req.StepUp) {
		return
	}

	if err := s.deps.Store.AppendAudit(ctx, AuditEntry{
		ClientID: tenantID,
		Actor:    userID,
		Action:   "vault.plain_export_authorized",
		Target:   req.VaultHeaderID,
		Details:  map[string]string{"vault_type": req.VaultType},
		At:       time.Now().UTC(),
	}); err != nil {
		writeError(w, http.StatusInternalServerError, "audit error")
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{"authorized": true})
}

func (s *Server) syncVault(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	_, adm, ok := auth.PrincipalFromContext(ctx)
	if !ok {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	userID := adm.ID

	var req ApiVaultSyncRequest
	if err := decodeJSONStrict(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON")
		return
	}

	if _, err := uuid.Parse(req.VaultHeaderID); err != nil {
		writeError(w, http.StatusBadRequest, "invalid vault_header_id")
		return
	}
	if req.VaultType != "personal" && req.VaultType != "client" {
		writeError(w, http.StatusBadRequest, "vault_type must be 'personal' or 'client'")
		return
	}

	var hdr interface{}
	var err error
	if req.VaultType == "personal" {
		hdr, err = s.getPersonalVaultHeaderIfEnabled(ctx, userID, req.VaultHeaderID)
	} else {
		h, err := s.checkClientVaultAccess(ctx, adm, req.VaultHeaderID, userID)
		if err != nil {
			if errors.Is(err, ErrNotFound) {
				writeError(w, http.StatusNotFound, "vault header not found")
			} else {
				writeError(w, http.StatusInternalServerError, "database error")
			}
			return
		}
		hdr = h
	}
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			writeError(w, http.StatusNotFound, "vault header not found")
		} else {
			writeError(w, http.StatusInternalServerError, "database error")
		}
		return
	}
	tenantID := getTenantIDFromHeader(hdr)

	const maxSyncItems = 500
	if len(req.Items) > maxSyncItems {
		writeError(w, http.StatusBadRequest, "too many items (max 500)")
		return
	}

	validTypes := map[string]bool{
		"password": true, "note": true, "card": true, "identity": true, "totp": true,
	}

	var items []VaultItem
	for _, apiItem := range req.Items {
		if _, err := uuid.Parse(apiItem.ID); err != nil {
			writeError(w, http.StatusBadRequest, "invalid item ID")
			return
		}
		if !validTypes[apiItem.Type] {
			writeError(w, http.StatusBadRequest, "invalid item type")
			return
		}
		if len(apiItem.Ciphertext) > 65536 {
			writeError(w, http.StatusBadRequest, "ciphertext too large (max 64 KiB)")
			return
		}
		if len(apiItem.Nonce) != 24 {
			writeError(w, http.StatusBadRequest, "nonce must be 24 bytes")
			return
		}
		if len(apiItem.WrappedKey) < 48 || len(apiItem.WrappedKey) > 256 {
			writeError(w, http.StatusBadRequest, "wrapped_key invalid length")
			return
		}
		if apiItem.AADVersion != aadVersionCurrent {
			writeError(w, http.StatusBadRequest, "AAD version must be 2")
			return
		}

		var deletedAt *time.Time
		if apiItem.DeletedAt != nil {
			if t, err := time.Parse(time.RFC3339, *apiItem.DeletedAt); err == nil {
				deletedAt = &t
			}
		}
		items = append(items, VaultItem{
			ID:            apiItem.ID,
			TenantID:      tenantID,
			ClientID:      apiItem.ClientID,
			VaultHeaderID: req.VaultHeaderID,
			UserID:        userID,
			Type:          apiItem.Type,
			Ciphertext:    apiItem.Ciphertext,
			Nonce:         apiItem.Nonce,
			WrappedKey:    apiItem.WrappedKey,
			AADVersion:    apiItem.AADVersion,
			SyncVersion:   apiItem.SyncVersion,
			DeletedAt:     deletedAt,
			CreatedAt:     mustParseTime(apiItem.CreatedAt),
			UpdatedAt:     mustParseTime(apiItem.UpdatedAt),
		})
	}

	var personalHeader *PersonalVaultHeader
	var clientHeader *ClientVaultHeader
	var existingHeader interface{}
	if req.VaultType == "personal" {
		existingHeader, err = s.deps.Store.GetPersonalVaultHeaderByID(ctx, userID, req.VaultHeaderID)
	} else {
		existingHeader, err = s.deps.Store.GetClientVaultHeaderByID(ctx, userID, req.VaultHeaderID)
	}
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			writeError(w, http.StatusNotFound, "vault header not found")
		} else {
			writeError(w, http.StatusInternalServerError, "database error")
		}
		return
	}

	if req.VaultType == "personal" {
		if req.PersonalHeader != nil {
			if req.PersonalHeader.ID != req.VaultHeaderID {
				writeError(w, http.StatusBadRequest, "header ID mismatch")
				return
			}
			if req.PersonalHeader.UserID != userID {
				writeError(w, http.StatusBadRequest, "header user ID mismatch")
				return
			}
			if len(req.PersonalHeader.MasterKeySalt) != 32 {
				writeError(w, http.StatusBadRequest, "master_key_salt must be 32 bytes")
				return
			}
			if len(req.PersonalHeader.RecoverySalt) != 32 {
				writeError(w, http.StatusBadRequest, "recovery_salt must be 32 bytes")
				return
			}
			if len(req.PersonalHeader.VEKNonce) != 24 {
				writeError(w, http.StatusBadRequest, "vek_nonce must be 24 bytes")
				return
			}
			if len(req.PersonalHeader.WrappedVEK) < 48 || len(req.PersonalHeader.WrappedVEK) > 256 {
				writeError(w, http.StatusBadRequest, "wrapped_vek invalid length")
				return
			}
			if len(req.PersonalHeader.RecoveryWrappedVEK) > 0 && (len(req.PersonalHeader.RecoveryWrappedVEK) < 48 || len(req.PersonalHeader.RecoveryWrappedVEK) > 256) {
				writeError(w, http.StatusBadRequest, "recovery_wrapped_vek invalid length")
				return
			}
			if err := validateArgon2Params(req.PersonalHeader.Argon2Params); err != nil {
				writeError(w, http.StatusBadRequest, err.Error())
				return
			}

			var createdAt time.Time
			if !req.PersonalHeader.CreatedAt.IsZero() {
				createdAt = req.PersonalHeader.CreatedAt
			} else {
				existingPersonal := existingHeader.(PersonalVaultHeader)
				createdAt = existingPersonal.CreatedAt
			}

			ph := PersonalVaultHeader{
				ID:                   req.VaultHeaderID,
				TenantID:             tenantID,
				UserID:               userID,
				DeviceKeyID:          req.PersonalHeader.DeviceKeyID,
				Argon2Params:         req.PersonalHeader.Argon2Params,
				MasterKeySalt:        req.PersonalHeader.MasterKeySalt,
				RecoverySalt:         req.PersonalHeader.RecoverySalt,
				VEKNonce:             req.PersonalHeader.VEKNonce,
				WrappedVEK:           req.PersonalHeader.WrappedVEK,
				RecoveryWrappedVEK:   req.PersonalHeader.RecoveryWrappedVEK,
				WrappedX25519PrivKey: req.PersonalHeader.WrappedX25519PrivKey,
				X25519WrapNonce:      req.PersonalHeader.X25519WrapNonce,
				SyncVersion:          req.PersonalHeader.SyncVersion,
				CreatedAt:            createdAt,
				UpdatedAt:            time.Now().UTC(),
			}
			personalHeader = &ph
		}
	} else {
		if req.ClientHeader != nil {
			if req.ClientHeader.ID != req.VaultHeaderID {
				writeError(w, http.StatusBadRequest, "header ID mismatch")
				return
			}
			if len(req.ClientHeader.CVKNonce) != 24 {
				writeError(w, http.StatusBadRequest, "cvk_nonce must be 24 bytes")
				return
			}
			if len(req.ClientHeader.WrappedCVK) < 48 || len(req.ClientHeader.WrappedCVK) > 256 {
				writeError(w, http.StatusBadRequest, "wrapped_cvk invalid length")
				return
			}

			var createdAt time.Time
			if !req.ClientHeader.CreatedAt.IsZero() {
				createdAt = req.ClientHeader.CreatedAt
			} else {
				existingClient := existingHeader.(ClientVaultHeader)
				createdAt = existingClient.CreatedAt
			}

			ch := ClientVaultHeader{
				ID:          req.VaultHeaderID,
				TenantID:    tenantID,
				ClientID:    req.ClientHeader.ClientID,
				CVKNonce:    req.ClientHeader.CVKNonce,
				WrappedCVK:  req.ClientHeader.WrappedCVK,
				WrappedCVKs: req.ClientHeader.WrappedCVKs,
				SyncVersion: req.ClientHeader.SyncVersion,
				CreatedAt:   createdAt,
				UpdatedAt:   time.Now().UTC(),
			}
			clientHeader = &ch
		}
	}

	pulledItems, pulledPersonalHeader, pulledClientHeader, serverVersion, err := s.deps.Store.SyncVault(ctx, tenantID, req.VaultHeaderID, userID, req.VaultType, req.SinceVersion, items, personalHeader, clientHeader)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			writeError(w, http.StatusForbidden, "access denied")
			return
		}
		writeError(w, http.StatusInternalServerError, "database error")
		return
	}

	var apiItems []ApiVaultItem
	for _, item := range pulledItems {
		apiItems = append(apiItems, toApiVaultItem(item))
	}

	var apiPersonalHeader *PersonalVaultHeader
	if pulledPersonalHeader != nil {
		ah := toApiPersonalVaultHeader(*pulledPersonalHeader)
		apiPersonalHeader = &ah
	}
	var apiClientHeader *ClientVaultHeader
	if pulledClientHeader != nil {
		ah := toApiClientVaultHeader(*pulledClientHeader)
		apiClientHeader = &ah
	}

	writeJSON(w, http.StatusOK, ApiVaultSyncResponse{
		Items:          apiItems,
		PersonalHeader: apiPersonalHeader,
		ClientHeader:   apiClientHeader,
		ServerVersion:  serverVersion,
	})
}

func (s *Server) auditRecoveryUse(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	_, adm, ok := auth.PrincipalFromContext(ctx)
	if !ok {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	userID := adm.ID

	var req ApiRecoveryAuditRequest
	if err := decodeJSONStrict(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON")
		return
	}

	if _, err := uuid.Parse(req.VaultHeaderID); err != nil {
		writeError(w, http.StatusBadRequest, "invalid vault_header_id")
		return
	}
	if req.VaultType != "personal" && req.VaultType != "client" {
		writeError(w, http.StatusBadRequest, "vault_type must be 'personal' or 'client'")
		return
	}

	var hdr interface{}
	var err error
	if req.VaultType == "personal" {
		hdr, err = s.getPersonalVaultHeaderIfEnabled(ctx, userID, req.VaultHeaderID)
	} else {
		hdr, err = s.checkClientVaultAccess(ctx, adm, req.VaultHeaderID, userID)
	}
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			writeError(w, http.StatusNotFound, "vault header not found")
		} else {
			writeError(w, http.StatusInternalServerError, "database error")
		}
		return
	}
	tenantID := getTenantIDFromHeader(hdr)

	err = s.deps.Store.AuditRecoveryUse(ctx, tenantID, req.VaultHeaderID, userID)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			writeError(w, http.StatusForbidden, "access denied")
			return
		}
		writeError(w, http.StatusInternalServerError, "database error")
		return
	}

	_ = s.deps.Store.AppendAudit(ctx, AuditEntry{
		ClientID: tenantID,
		Actor:    userID,
		Action:   "vault.recovery_used",
		Target:   req.VaultHeaderID,
		Details:  map[string]string{"vault_type": req.VaultType},
		At:       time.Now().UTC(),
	})

	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) rotateVaultKeys(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	_, adm, ok := auth.PrincipalFromContext(ctx)
	if !ok {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	userID := adm.ID

	var req ApiRotateVaultKeysRequest
	if err := decodeJSONStrict(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON")
		return
	}

	if req.VaultType != "personal" {
		writeError(w, http.StatusBadRequest, "vault rotation currently only supported for personal vaults")
		return
	}

	if _, err := uuid.Parse(req.VaultHeaderID); err != nil {
		writeError(w, http.StatusBadRequest, "invalid vault_header_id")
		return
	}

	h, err := s.getPersonalVaultHeaderIfEnabled(ctx, userID, req.VaultHeaderID)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			writeError(w, http.StatusNotFound, "personal vault header not found")
		} else {
			writeError(w, http.StatusInternalServerError, "database error")
		}
		return
	}

	if len(req.NewMasterKeySalt) != 32 {
		writeError(w, http.StatusBadRequest, "new_master_key_salt must be 32 bytes")
		return
	}
	if len(req.NewRecoverySalt) != 32 {
		writeError(w, http.StatusBadRequest, "new_recovery_salt must be 32 bytes")
		return
	}
	if len(req.NewVEKNonce) != 24 {
		writeError(w, http.StatusBadRequest, "new_vek_nonce must be 24 bytes")
		return
	}
	if len(req.NewWrappedVEK) < 48 || len(req.NewWrappedVEK) > 256 {
		writeError(w, http.StatusBadRequest, "new_wrapped_vek invalid length")
		return
	}
	if len(req.NewRecoveryWrappedVEK) > 0 && (len(req.NewRecoveryWrappedVEK) < 48 || len(req.NewRecoveryWrappedVEK) > 256) {
		writeError(w, http.StatusBadRequest, "new_recovery_wrapped_vek invalid length")
		return
	}
	if len(req.NewWrappedX25519PrivKey) > 0 && (len(req.NewWrappedX25519PrivKey) < 48 || len(req.NewWrappedX25519PrivKey) > 256) {
		writeError(w, http.StatusBadRequest, "new_wrapped_x25519_privkey invalid length")
		return
	}
	if len(req.NewX25519WrapNonce) > 0 && len(req.NewX25519WrapNonce) != 24 {
		writeError(w, http.StatusBadRequest, "new_x25519_wrap_nonce must be 24 bytes")
		return
	}
	if len(req.NewX25519PubKey) != 32 {
		writeError(w, http.StatusBadRequest, "new_x25519_pubkey must be 32 bytes")
		return
	}

	validTypes := map[string]bool{
		"password": true, "note": true, "card": true, "identity": true, "totp": true,
	}

	// Validate all re-encrypted items
	for _, apiItem := range req.ReencryptedItems {
		if _, err := uuid.Parse(apiItem.ID); err != nil {
			writeError(w, http.StatusBadRequest, "invalid item ID in reencrypted_items")
			return
		}
		if !validTypes[apiItem.Type] {
			writeError(w, http.StatusBadRequest, "invalid item type in reencrypted_items")
			return
		}
		if len(apiItem.Ciphertext) > 65536 {
			writeError(w, http.StatusBadRequest, "ciphertext too large (max 64 KiB) in reencrypted_items")
			return
		}
		if len(apiItem.Nonce) != 24 {
			writeError(w, http.StatusBadRequest, "nonce must be 24 bytes in reencrypted_items")
			return
		}
		if len(apiItem.WrappedKey) < 48 || len(apiItem.WrappedKey) > 256 {
			writeError(w, http.StatusBadRequest, "wrapped_key invalid length in reencrypted_items")
			return
		}
		if apiItem.AADVersion != aadVersionCurrent {
			writeError(w, http.StatusBadRequest, "AAD version must be 2 in reencrypted_items")
			return
		}
	}

	// Update user's X25519 public key on server
	if err := s.deps.Store.UpdateUserX25519PubKey(ctx, userID, req.NewX25519PubKey); err != nil {
		writeError(w, http.StatusInternalServerError, "failed to update X25519 public key")
		return
	}

	// Convert reencrypted items to store format
	var reencryptedItems []VaultItem
	for _, apiItem := range req.ReencryptedItems {
		var deletedAt *time.Time
		if apiItem.DeletedAt != nil {
			if t, err := time.Parse(time.RFC3339, *apiItem.DeletedAt); err == nil {
				deletedAt = &t
			}
		}
		reencryptedItems = append(reencryptedItems, VaultItem{
			ID:            apiItem.ID,
			TenantID:      h.TenantID,
			ClientID:      apiItem.ClientID,
			VaultHeaderID: req.VaultHeaderID,
			UserID:        userID,
			Type:          apiItem.Type,
			Ciphertext:    apiItem.Ciphertext,
			Nonce:         apiItem.Nonce,
			WrappedKey:    apiItem.WrappedKey,
			AADVersion:    apiItem.AADVersion,
			SyncVersion:   apiItem.SyncVersion,
			DeletedAt:     deletedAt,
			CreatedAt:     mustParseTime(apiItem.CreatedAt),
			UpdatedAt:     mustParseTime(apiItem.UpdatedAt),
		})
	}

	updatedHeader, updatedItems, serverVersion, err := s.deps.Store.RotatePersonalVaultKeys(ctx, h.TenantID, req.VaultHeaderID, userID,
		req.NewMasterKeySalt, req.NewRecoverySalt, req.NewVEKNonce, req.NewWrappedVEK,
		req.NewRecoveryWrappedVEK, req.NewWrappedX25519PrivKey, req.NewX25519WrapNonce,
		reencryptedItems)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			writeError(w, http.StatusForbidden, "access denied")
			return
		}
		writeError(w, http.StatusInternalServerError, "database error")
		return
	}

	_ = s.deps.Store.AppendAudit(ctx, AuditEntry{
		ClientID: h.TenantID,
		Actor:    userID,
		Action:   "vault.personal.rotate_keys",
		Target:   req.VaultHeaderID,
		Details:  map[string]string{"item_count": strconv.Itoa(len(updatedItems))},
		At:       time.Now().UTC(),
	})

	writeJSON(w, http.StatusOK, ApiVaultSyncResponse{
		Items:          toApiVaultItems(updatedItems),
		PersonalHeader: toApiPersonalVaultHeaderPtr(updatedHeader),
		ServerVersion:  serverVersion,
	})
}

func (s *Server) rotateClientVaultCVK(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	_, adm, ok := auth.PrincipalFromContext(ctx)
	if !ok {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	userID := adm.ID

	var req ApiRotateClientVaultCVKRequest
	if err := decodeJSONStrict(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON")
		return
	}

	if _, err := uuid.Parse(req.ClientVaultID); err != nil {
		writeError(w, http.StatusBadRequest, "invalid client_vault_id")
		return
	}

	h, err := s.checkClientVaultAccess(ctx, adm, req.ClientVaultID, userID)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			writeError(w, http.StatusNotFound, "client vault header not found")
		} else {
			writeError(w, http.StatusInternalServerError, "database error")
		}
		return
	}

	if !adm.CanWriteTenant(h.ClientID) {
		writeError(w, http.StatusForbidden, "insufficient role to rotate CVK")
		return
	}

	// Require passkey step up for CVK rotation (weakens protection for removed member)
	target := stepUpCVKRotationV1{
		ClientVaultID: req.ClientVaultID,
		RemovedUserID: "", // Would be provided by admin in console
	}
	if !s.requireActionStepUp(w, r, StepUpActionCVKRotation, target, nil) {
		return
	}

	if len(req.NewCVKNonce) != 24 {
		writeError(w, http.StatusBadRequest, "new_cvk_nonce must be 24 bytes")
		return
	}
	if len(req.NewWrappedCVK) < 48 || len(req.NewWrappedCVK) > 256 {
		writeError(w, http.StatusBadRequest, "new_wrapped_cvk invalid length")
		return
	}

	// Validate wrapped_cvks structure
	var wrappedCVKsMap map[string]json.RawMessage
	if err := json.Unmarshal(req.NewWrappedCVKs, &wrappedCVKsMap); err != nil {
		writeError(w, http.StatusBadRequest, "new_wrapped_cvks must be valid JSON object")
		return
	}
	for memberID, wrappedCVKRaw := range wrappedCVKsMap {
		if _, err := uuid.Parse(memberID); err != nil {
			writeError(w, http.StatusBadRequest, "invalid member_user_id in new_wrapped_cvks")
			return
		}
		var cvkEntry struct {
			WrappedCVK []byte `json:"wrapped_cvk"`
			Nonce      []byte `json:"nonce"`
		}
		if err := json.Unmarshal(wrappedCVKRaw, &cvkEntry); err != nil {
			writeError(w, http.StatusBadRequest, "new_wrapped_cvks entry must have wrapped_cvk and nonce")
			return
		}
		if len(cvkEntry.WrappedCVK) < 48 || len(cvkEntry.WrappedCVK) > 256 {
			writeError(w, http.StatusBadRequest, "wrapped_cvk invalid length for member "+memberID)
			return
		}
		if len(cvkEntry.Nonce) != 24 {
			writeError(w, http.StatusBadRequest, "nonce must be 24 bytes for member "+memberID)
			return
		}
	}

	validTypes := map[string]bool{
		"password": true, "note": true, "card": true, "identity": true, "totp": true,
	}

	// Validate all re-encrypted items
	for _, apiItem := range req.ReencryptedItems {
		if _, err := uuid.Parse(apiItem.ID); err != nil {
			writeError(w, http.StatusBadRequest, "invalid item ID in reencrypted_items")
			return
		}
		if !validTypes[apiItem.Type] {
			writeError(w, http.StatusBadRequest, "invalid item type in reencrypted_items")
			return
		}
		if len(apiItem.Ciphertext) > 65536 {
			writeError(w, http.StatusBadRequest, "ciphertext too large (max 64 KiB) in reencrypted_items")
			return
		}
		if len(apiItem.Nonce) != 24 {
			writeError(w, http.StatusBadRequest, "nonce must be 24 bytes in reencrypted_items")
			return
		}
		if len(apiItem.WrappedKey) < 48 || len(apiItem.WrappedKey) > 256 {
			writeError(w, http.StatusBadRequest, "wrapped_key invalid length in reencrypted_items")
			return
		}
		if apiItem.AADVersion != aadVersionCurrent {
			writeError(w, http.StatusBadRequest, "AAD version must be 2 in reencrypted_items")
			return
		}
	}

	var reencryptedItems []VaultItem
	for _, apiItem := range req.ReencryptedItems {
		var deletedAt *time.Time
		if apiItem.DeletedAt != nil {
			if t, err := time.Parse(time.RFC3339, *apiItem.DeletedAt); err == nil {
				deletedAt = &t
			}
		}
		reencryptedItems = append(reencryptedItems, VaultItem{
			ID:            apiItem.ID,
			TenantID:      h.TenantID,
			ClientID:      apiItem.ClientID,
			VaultHeaderID: req.ClientVaultID,
			UserID:        userID,
			Type:          apiItem.Type,
			Ciphertext:    apiItem.Ciphertext,
			Nonce:         apiItem.Nonce,
			WrappedKey:    apiItem.WrappedKey,
			AADVersion:    apiItem.AADVersion,
			SyncVersion:   apiItem.SyncVersion,
			DeletedAt:     deletedAt,
			CreatedAt:     mustParseTime(apiItem.CreatedAt),
			UpdatedAt:     mustParseTime(apiItem.UpdatedAt),
		})
	}

	updatedHeader, updatedItems, serverVersion, err := s.deps.Store.RotateClientVaultCVK(ctx, h.TenantID, req.ClientVaultID, userID,
		req.NewCVKNonce, req.NewWrappedCVK, req.NewWrappedCVKs, reencryptedItems)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			writeError(w, http.StatusForbidden, "access denied")
			return
		}
		writeError(w, http.StatusInternalServerError, "database error")
		return
	}

	_ = s.deps.Store.AppendAudit(ctx, AuditEntry{
		ClientID: h.TenantID,
		Actor:    userID,
		Action:   "vault.client.cvk_rotated",
		Target:   req.ClientVaultID,
		Details:  map[string]string{"item_count": strconv.Itoa(len(updatedItems))},
		At:       time.Now().UTC(),
	})

	writeJSON(w, http.StatusOK, ApiRotateClientVaultCVKResponse{
		ClientVaultHeader: toApiClientVaultHeaderPtr(updatedHeader),
		Items:             toApiVaultItems(updatedItems),
		ServerVersion:     serverVersion,
	})
}

func (s *Server) listClientVaultMembers(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	_, adm, ok := auth.PrincipalFromContext(ctx)
	if !ok {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	userID := adm.ID

	clientVaultID := strings.TrimSpace(r.PathValue("id"))
	if _, err := uuid.Parse(clientVaultID); err != nil {
		writeError(w, http.StatusBadRequest, "invalid client vault ID")
		return
	}

	h, err := s.deps.Store.GetClientVaultHeaderByID(ctx, userID, clientVaultID)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			writeError(w, http.StatusNotFound, "client vault header not found")
		} else {
			writeError(w, http.StatusInternalServerError, "database error")
		}
		return
	}

	if !adm.CanAccessTenant(h.ClientID) || !s.clientFeatureEnabled(ctx, h.TenantID, "vault") {
		writeError(w, http.StatusNotFound, "client vault header not found")
		return
	}

	members, err := s.deps.Store.ListClientVaultMembers(ctx, h.TenantID, clientVaultID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "database error")
		return
	}

	var apiMembers []ApiClientVaultMember
	for _, m := range members {
		var removedAt *string
		if m.RemovedAt != nil {
			s := m.RemovedAt.UTC().Format(time.RFC3339)
			removedAt = &s
		}
		apiMembers = append(apiMembers, ApiClientVaultMember{
			ID:            m.ID,
			TenantID:      m.TenantID,
			ClientVaultID: m.ClientVaultID,
			UserID:        m.UserID,
			X25519PubKey:  m.X25519PubKey,
			AddedBy:       m.AddedBy,
			AddedAt:       m.AddedAt.UTC().Format(time.RFC3339),
			RemovedAt:     removedAt,
			RemovedBy:     m.RemovedBy,
		})
	}

	writeJSON(w, http.StatusOK, ApiListClientVaultMembersResponse{Members: apiMembers})
}

func (s *Server) addClientVaultMember(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	_, adm, ok := auth.PrincipalFromContext(ctx)
	if !ok {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	userID := adm.ID

	clientVaultID := strings.TrimSpace(r.PathValue("id"))
	if _, err := uuid.Parse(clientVaultID); err != nil {
		writeError(w, http.StatusBadRequest, "invalid client vault ID")
		return
	}

	// Check vault access before validating request body to return 403/404 for cross-tenant access
	h, err := s.checkClientVaultAccess(ctx, adm, clientVaultID, userID)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			writeError(w, http.StatusNotFound, "client vault header not found")
		} else {
			writeError(w, http.StatusInternalServerError, "database error")
		}
		return
	}

	var req ApiAddClientVaultMemberRequest
	if err := decodeJSONStrict(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON")
		return
	}

	if req.UserID == "" {
		writeError(w, http.StatusBadRequest, "user_id required")
		return
	}
	if _, err := uuid.Parse(req.UserID); err != nil {
		writeError(w, http.StatusBadRequest, "invalid user_id")
		return
	}
	if len(req.X25519PubKey) != 32 {
		writeError(w, http.StatusBadRequest, "x25519_pubkey must be 32 bytes")
		return
	}
	if len(req.WrappedCVK) < 48 || len(req.WrappedCVK) > 256 {
		writeError(w, http.StatusBadRequest, "wrapped_cvk invalid length")
		return
	}
	if len(req.CVKWrapNonce) != 24 {
		writeError(w, http.StatusBadRequest, "cvk_wrap_nonce must be 24 bytes")
		return
	}

	if !adm.CanWriteTenant(h.ClientID) {
		writeError(w, http.StatusForbidden, "insufficient role to add vault member")
		return
	}

	// Check if user is already a member
	existing, err := s.deps.Store.GetClientVaultMember(ctx, h.TenantID, clientVaultID, req.UserID)
	if err == nil && existing.RemovedAt == nil {
		writeError(w, http.StatusConflict, "user is already a member of this vault")
		return
	}

	// Require passkey step up for adding a member (changes access control)
	target := stepUpClientVaultMemberAddV1{
		ClientVaultID: clientVaultID,
		UserID:        req.UserID,
	}
	if !s.requireActionStepUp(w, r, StepUpActionClientVaultMemberAdd, target, nil) {
		return
	}

	member, err := s.deps.Store.AddClientVaultMember(ctx, h.TenantID, clientVaultID, req.UserID, userID,
		req.X25519PubKey, req.WrappedCVK, req.CVKWrapNonce)
	if err != nil {
		if errors.Is(err, ErrConflict) {
			writeError(w, http.StatusConflict, "user is already a member of this vault")
			return
		}
		writeError(w, http.StatusInternalServerError, "database error")
		return
	}

	_ = s.deps.Store.AppendAudit(ctx, AuditEntry{
		ClientID: h.ClientID,
		Actor:    userID,
		Action:   "vault.client.member_added",
		Target:   clientVaultID,
		Details:  map[string]string{"added_user_id": req.UserID},
		At:       time.Now().UTC(),
	})

	var removedAt *string
	if member.RemovedAt != nil {
		s := member.RemovedAt.UTC().Format(time.RFC3339)
		removedAt = &s
	}
	writeJSON(w, http.StatusCreated, ApiAddClientVaultMemberResponse{
		Member: &ApiClientVaultMember{
			ID:            member.ID,
			TenantID:      member.TenantID,
			ClientVaultID: member.ClientVaultID,
			UserID:        member.UserID,
			X25519PubKey:  member.X25519PubKey,
			AddedBy:       member.AddedBy,
			AddedAt:       member.AddedAt.UTC().Format(time.RFC3339),
			RemovedAt:     removedAt,
			RemovedBy:     member.RemovedBy,
		},
	})
}

func (s *Server) removeClientVaultMember(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	_, adm, ok := auth.PrincipalFromContext(ctx)
	if !ok {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	userID := adm.ID

	clientVaultID := strings.TrimSpace(r.PathValue("id"))
	if _, err := uuid.Parse(clientVaultID); err != nil {
		writeError(w, http.StatusBadRequest, "invalid client vault ID")
		return
	}

	// Check vault access before validating other params to return 403/404 for cross-tenant access
	h, err := s.checkClientVaultAccess(ctx, adm, clientVaultID, userID)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			writeError(w, http.StatusNotFound, "client vault header not found")
		} else {
			writeError(w, http.StatusInternalServerError, "database error")
		}
		return
	}

	if !adm.CanWriteTenant(h.ClientID) {
		writeError(w, http.StatusForbidden, "insufficient role to remove vault member")
		return
	}

	removedUserID := strings.TrimSpace(r.PathValue("userID"))
	if _, err := uuid.Parse(removedUserID); err != nil {
		writeError(w, http.StatusBadRequest, "invalid user ID")
		return
	}

	if removedUserID == userID {
		writeError(w, http.StatusBadRequest, "cannot remove yourself from the vault")
		return
	}

	// Check if user is a member
	_, err = s.deps.Store.GetClientVaultMember(ctx, h.TenantID, clientVaultID, removedUserID)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			writeError(w, http.StatusNotFound, "user is not a member of this vault")
		} else {
			writeError(w, http.StatusInternalServerError, "database error")
		}
		return
	}

	// Require passkey step up for removing a member (weakens protection)
	target := stepUpClientVaultMemberRemoveV1{
		ClientVaultID: clientVaultID,
		RemovedUserID: removedUserID,
	}
	if !s.requireActionStepUp(w, r, StepUpActionClientVaultMemberRemove, target, nil) {
		return
	}

	member, err := s.deps.Store.RemoveClientVaultMember(ctx, h.TenantID, clientVaultID, removedUserID, userID)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			writeError(w, http.StatusNotFound, "user is not a member of this vault")
			return
		}
		writeError(w, http.StatusInternalServerError, "database error")
		return
	}

	_ = s.deps.Store.AppendAudit(ctx, AuditEntry{
		ClientID: h.ClientID,
		Actor:    userID,
		Action:   "vault.client.member_removed",
		Target:   clientVaultID,
		Details:  map[string]string{"removed_user_id": removedUserID},
		At:       time.Now().UTC(),
	})

	var removedAt *string
	if member.RemovedAt != nil {
		s := member.RemovedAt.UTC().Format(time.RFC3339)
		removedAt = &s
	}
	writeJSON(w, http.StatusOK, ApiAddClientVaultMemberResponse{
		Member: &ApiClientVaultMember{
			ID:            member.ID,
			TenantID:      member.TenantID,
			ClientVaultID: member.ClientVaultID,
			UserID:        member.UserID,
			X25519PubKey:  member.X25519PubKey,
			AddedBy:       member.AddedBy,
			AddedAt:       member.AddedAt.UTC().Format(time.RFC3339),
			RemovedAt:     removedAt,
			RemovedBy:     member.RemovedBy,
		},
	})
}

func (s *Server) rotateClientVaultCVKWithMembers(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	_, adm, ok := auth.PrincipalFromContext(ctx)
	if !ok {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	userID := adm.ID

	clientVaultID := strings.TrimSpace(r.PathValue("id"))
	if _, err := uuid.Parse(clientVaultID); err != nil {
		writeError(w, http.StatusBadRequest, "invalid client vault ID")
		return
	}

	// Check vault access before validating request body to return 403/404 for cross-tenant access
	h, err := s.checkClientVaultAccess(ctx, adm, clientVaultID, userID)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			writeError(w, http.StatusNotFound, "client vault header not found")
		} else {
			writeError(w, http.StatusInternalServerError, "database error")
		}
		return
	}

	var req ApiRotateClientVaultCVKWithMembersRequest
	if err := decodeJSONStrict(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON")
		return
	}

	if req.ClientVaultID != clientVaultID {
		writeError(w, http.StatusBadRequest, "client_vault_id mismatch")
		return
	}

	if req.RemovedUserID == "" {
		writeError(w, http.StatusBadRequest, "removed_user_id required")
		return
	}
	if _, err := uuid.Parse(req.RemovedUserID); err != nil {
		writeError(w, http.StatusBadRequest, "invalid removed_user_id")
		return
	}

	if !adm.CanWriteTenant(h.ClientID) {
		writeError(w, http.StatusForbidden, "insufficient role to rotate CVK")
		return
	}

	// Require passkey step up for CVK rotation (weakens protection for removed member)
	target := stepUpCVKRotationV1{
		ClientVaultID: clientVaultID,
		RemovedUserID: req.RemovedUserID,
	}
	if !s.requireActionStepUp(w, r, StepUpActionCVKRotation, target, nil) {
		return
	}

	if len(req.NewCVKNonce) != 24 {
		writeError(w, http.StatusBadRequest, "new_cvk_nonce must be 24 bytes")
		return
	}
	if len(req.NewWrappedCVK) < 48 || len(req.NewWrappedCVK) > 256 {
		writeError(w, http.StatusBadRequest, "new_wrapped_cvk invalid length")
		return
	}

	// Validate wrapped_cvks structure
	var wrappedCVKsMap map[string]json.RawMessage
	if err := json.Unmarshal(req.NewWrappedCVKs, &wrappedCVKsMap); err != nil {
		writeError(w, http.StatusBadRequest, "new_wrapped_cvks must be valid JSON object")
		return
	}

	// Verify every remaining member is covered
	members, err := s.deps.Store.ListClientVaultMembers(ctx, h.TenantID, clientVaultID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "database error")
		return
	}

	remainingMemberIDs := make(map[string]bool)
	for _, m := range members {
		if m.UserID != req.RemovedUserID {
			remainingMemberIDs[m.UserID] = true
		}
	}

	for memberID := range wrappedCVKsMap {
		if _, err := uuid.Parse(memberID); err != nil {
			writeError(w, http.StatusBadRequest, "invalid member_user_id in new_wrapped_cvks")
			return
		}
		if memberID == req.RemovedUserID {
			writeError(w, http.StatusBadRequest, "removed user must not be in new_wrapped_cvks")
			return
		}
		delete(remainingMemberIDs, memberID)
	}

	if len(remainingMemberIDs) > 0 {
		writeError(w, http.StatusBadRequest, "new_wrapped_cvks missing entries for remaining members")
		return
	}

	// Validate all re-encrypted items
	validTypes := map[string]bool{
		"password": true, "note": true, "card": true, "identity": true, "totp": true,
	}
	for _, apiItem := range req.ReencryptedItems {
		if _, err := uuid.Parse(apiItem.ID); err != nil {
			writeError(w, http.StatusBadRequest, "invalid item ID in reencrypted_items")
			return
		}
		if !validTypes[apiItem.Type] {
			writeError(w, http.StatusBadRequest, "invalid item type in reencrypted_items")
			return
		}
		if len(apiItem.Ciphertext) > 65536 {
			writeError(w, http.StatusBadRequest, "ciphertext too large (max 64 KiB) in reencrypted_items")
			return
		}
		if len(apiItem.Nonce) != 24 {
			writeError(w, http.StatusBadRequest, "nonce must be 24 bytes in reencrypted_items")
			return
		}
		if len(apiItem.WrappedKey) < 48 || len(apiItem.WrappedKey) > 256 {
			writeError(w, http.StatusBadRequest, "wrapped_key invalid length in reencrypted_items")
			return
		}
		if apiItem.AADVersion != aadVersionCurrent {
			writeError(w, http.StatusBadRequest, "AAD version must be 2 in reencrypted_items")
			return
		}
	}

	// Verify all current items are covered in reencrypted_items
	currentItems, err := s.deps.Store.ListVaultItems(ctx, h.TenantID, clientVaultID, userID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "database error")
		return
	}

	currentItemIDs := make(map[string]bool)
	for _, item := range currentItems {
		if item.DeletedAt == nil {
			currentItemIDs[item.ID] = true
		}
	}

	for _, apiItem := range req.ReencryptedItems {
		delete(currentItemIDs, apiItem.ID)
	}

	if len(currentItemIDs) > 0 {
		writeError(w, http.StatusBadRequest, "reencrypted_items missing entries for existing items")
		return
	}

	var reencryptedItems []VaultItem
	for _, apiItem := range req.ReencryptedItems {
		var deletedAt *time.Time
		if apiItem.DeletedAt != nil {
			if t, err := time.Parse(time.RFC3339, *apiItem.DeletedAt); err == nil {
				deletedAt = &t
			}
		}
		reencryptedItems = append(reencryptedItems, VaultItem{
			ID:            apiItem.ID,
			TenantID:      h.TenantID,
			ClientID:      apiItem.ClientID,
			VaultHeaderID: clientVaultID,
			UserID:        userID,
			Type:          apiItem.Type,
			Ciphertext:    apiItem.Ciphertext,
			Nonce:         apiItem.Nonce,
			WrappedKey:    apiItem.WrappedKey,
			AADVersion:    apiItem.AADVersion,
			SyncVersion:   apiItem.SyncVersion,
			DeletedAt:     deletedAt,
			CreatedAt:     mustParseTime(apiItem.CreatedAt),
			UpdatedAt:     mustParseTime(apiItem.UpdatedAt),
		})
	}

	previousSyncVersion := h.SyncVersion
	updatedHeader, updatedItems, serverVersion, err := s.deps.Store.RotateClientVaultCVK(ctx, h.TenantID, clientVaultID, userID,
		req.NewCVKNonce, req.NewWrappedCVK, req.NewWrappedCVKs, reencryptedItems)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			writeError(w, http.StatusForbidden, "access denied")
			return
		}
		writeError(w, http.StatusInternalServerError, "database error")
		return
	}

	// Update client vault header with rotation info
	now := time.Now().UTC()
	err = s.deps.Store.UpdateClientVaultHeaderRotation(ctx, h.TenantID, clientVaultID, userID, now)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "database error")
		return
	}

	// Record CVK rotation audit
	rotation := ClientVaultCVKRotation{
		ID:                   uuid.New().String(),
		TenantID:             h.TenantID,
		ClientVaultID:        clientVaultID,
		RotatedBy:            userID,
		RotatedAt:            now,
		RemovedUserID:        req.RemovedUserID,
		PreviousSyncVersion:  previousSyncVersion,
		NewSyncVersion:       serverVersion,
		ReencryptedItemCount: len(updatedItems),
		MemberCount:          len(members) - 1, // minus removed member
	}
	_, _ = s.deps.Store.CreateClientVaultCVKRotation(ctx, rotation)

	_ = s.deps.Store.AppendAudit(ctx, AuditEntry{
		ClientID: h.ClientID,
		Actor:    userID,
		Action:   "vault.client.cvk_rotated",
		Target:   clientVaultID,
		Details:  map[string]string{"item_count": strconv.Itoa(len(updatedItems)), "removed_user_id": req.RemovedUserID},
		At:       time.Now().UTC(),
	})

	writeJSON(w, http.StatusOK, ApiRotateClientVaultCVKResponse{
		ClientVaultHeader: toApiClientVaultHeaderPtr(updatedHeader),
		Items:             toApiVaultItems(updatedItems),
		ServerVersion:     serverVersion,
	})
}

func toApiVaultItems(items []VaultItem) []ApiVaultItem {
	var apiItems []ApiVaultItem
	for _, item := range items {
		apiItems = append(apiItems, toApiVaultItem(item))
	}
	return apiItems
}

func toApiPersonalVaultHeaderPtr(h *PersonalVaultHeader) *PersonalVaultHeader {
	if h == nil {
		return nil
	}
	ah := toApiPersonalVaultHeader(*h)
	return &ah
}

func toApiClientVaultHeaderPtr(h *ClientVaultHeader) *ClientVaultHeader {
	if h == nil {
		return nil
	}
	ah := toApiClientVaultHeader(*h)
	return &ah
}

func mustParseTime(s string) time.Time {
	t, _ := time.Parse(time.RFC3339, s)
	return t
}

// stepUpCVKRotationV1 is the canonical target for CVK rotation step-up (B-017).
type stepUpCVKRotationV1 struct {
	ClientVaultID string `json:"client_vault_id"`
	RemovedUserID string `json:"removed_user_id"`
}

func (t stepUpCVKRotationV1) CanonicalJSON() ([]byte, error) {
	return json.Marshal(t)
}
