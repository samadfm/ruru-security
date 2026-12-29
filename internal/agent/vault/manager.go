// SPDX-License-Identifier: AGPL-3.0-only
package vault

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/ruru-security/ruru/internal/agent/state"
	"github.com/ruru-security/ruru/internal/passwordvault"
)

// NewVaultManager creates a new vault manager.
func NewVaultManager(dataDir, deviceKeyID string, deviceKey []byte, identity *state.Identity, client VaultClient) *VaultManager {
	return &VaultManager{
		dataDir:     dataDir,
		deviceKeyID: deviceKeyID,
		deviceKey:   deviceKey,
		identity:    identity,
		client:      client,
		sessions:    make(map[string]*VaultSession),
	}
}

// HandleIPC handles an IPC request from the tray.
func (m *VaultManager) HandleIPC(ctx context.Context, req VaultIPCRequest) VaultIPCResponse {
	switch req.Type {
	case VaultIPCUnlock:
		return m.handleUnlock(ctx, req.Payload)
	case VaultIPCLock:
		return m.handleLock(req.Payload)
	case VaultIPCGetItems:
		return m.handleGetItems(req.Payload)
	case VaultIPCAddItem:
		return m.handleAddItem(ctx, req.Payload)
	case VaultIPCUpdateItem:
		return m.handleUpdateItem(ctx, req.Payload)
	case VaultIPCDeleteItem:
		return m.handleDeleteItem(ctx, req.Payload)
	case VaultIPCSync:
		return m.handleSync(ctx, req.Payload)
	case VaultIPCRecoveryUnlock:
		return m.handleRecoveryUnlock(ctx, req.Payload)
	case VaultIPCChangeMasterKey:
		return m.handleChangeMasterKey(ctx, req.Payload)
	case VaultIPCGetStatus:
		return m.handleGetStatus(req.Payload)
	default:
		return VaultIPCResponse{
			Type:    req.Type,
			Success: false,
			Error:   "unknown vault IPC type: " + string(req.Type),
		}
	}
}

func (m *VaultManager) handleUnlock(ctx context.Context, payload json.RawMessage) VaultIPCResponse {
	var req UnlockRequest
	if err := json.Unmarshal(payload, &req); err != nil {
		return VaultIPCResponse{Type: VaultIPCUnlock, Success: false, Error: "invalid request: " + err.Error()}
	}

	if req.MasterPassword == "" {
		return VaultIPCResponse{Type: VaultIPCUnlock, Success: false, Error: "master password required"}
	}
	if req.VaultType != "personal" && req.VaultType != "client" {
		return VaultIPCResponse{Type: VaultIPCUnlock, Success: false, Error: "vault_type must be 'personal' or 'client'"}
	}
	if req.VaultType == "client" && req.ClientID == "" {
		return VaultIPCResponse{Type: VaultIPCUnlock, Success: false, Error: "client_id required for client vault"}
	}

	// Load or create vault header
	vaultHeader, err := m.loadOrCreateVaultHeader(ctx, req.VaultType, req.ClientID)
	if err != nil {
		return VaultIPCResponse{Type: VaultIPCUnlock, Success: false, Error: "load vault header: " + err.Error()}
	}

	// Derive master key
	masterKey, err := passwordvault.DeriveMasterKey(req.MasterPassword, m.deviceKey, vaultHeader.MasterKeySalt[:], vaultHeader.Argon2Params)
	if err != nil {
		return VaultIPCResponse{Type: VaultIPCUnlock, Success: false, Error: "derive master key: " + err.Error()}
	}

	// Unwrap VEK
	vek, err := passwordvault.UnwrapKey(masterKey, vaultHeader.WrappedVEK)
	if err != nil {
		return VaultIPCResponse{Type: VaultIPCUnlock, Success: false, Error: "unwrap VEK: invalid master password"}
	}

	// Load items from local cache
	items, err := m.loadLocalItems(vaultHeader.ID)
	if err != nil {
		// If local cache missing, pull from server
		items, vaultHeader, err = m.client.PullVault(ctx, vaultHeader.ID, 0)
		if err != nil {
			return VaultIPCResponse{Type: VaultIPCUnlock, Success: false, Error: "pull vault: " + err.Error()}
		}
	}

	// Decrypt items
	decryptedItems := make([]DecryptedItem, 0, len(items))
	itemMap := make(map[string]*passwordvault.VaultItem, len(items))
	for _, item := range items {
		if item.DeletedAt != nil {
			continue
		}
		data, err := passwordvault.DecryptItem(vek, item.Ciphertext, item.Nonce, item.WrappedKey)
		if err != nil {
			// Skip items that can't be decrypted
			continue
		}
		decryptedItems = append(decryptedItems, DecryptedItem{
			ID:           item.ID,
			Type:         item.Type,
			Title:        item.Title,
			Username:     data.Username,
			Password:     data.Password,
			URL:          data.URL,
			TOTPSecret:   data.TOTPSecret,
			Notes:        data.Notes,
			Card:         data.Card,
			Identity:     data.Identity,
			CustomFields: data.CustomFields,
			CreatedAt:    item.CreatedAt,
			UpdatedAt:    item.UpdatedAt,
		})
		itemMap[item.ID] = item
	}

	// Create session
	session := &VaultSession{
		VaultHeader: vaultHeader,
		VEK:         vek,
		Items:       itemMap,
		Locked:      false,
		LastAccess:  time.Now(),
	}
	m.mu.Lock()
	m.sessions[vaultHeader.ID] = session
	m.mu.Unlock()

	respPayload, _ := json.Marshal(UnlockResponse{
		VaultHeaderID: vaultHeader.ID,
		Items:         decryptedItems,
		Locked:        false,
	})
	return VaultIPCResponse{Type: VaultIPCUnlock, Success: true, Payload: respPayload}
}

func (m *VaultManager) handleLock(payload json.RawMessage) VaultIPCResponse {
	var req LockRequest
	if err := json.Unmarshal(payload, &req); err != nil {
		return VaultIPCResponse{Type: VaultIPCLock, Success: false, Error: "invalid request: " + err.Error()}
	}

	m.mu.Lock()
	for id, session := range m.sessions {
		// Zero out VEK
		for i := range session.VEK {
			session.VEK[i] = 0
		}
		session.Locked = true
		session.VEK = nil
		delete(m.sessions, id)
	}
	m.mu.Unlock()

	respPayload, _ := json.Marshal(LockResponse{Locked: true})
	return VaultIPCResponse{Type: VaultIPCLock, Success: true, Payload: respPayload}
}

func (m *VaultManager) handleGetItems(payload json.RawMessage) VaultIPCResponse {
	var req GetItemsRequest
	if err := json.Unmarshal(payload, &req); err != nil {
		return VaultIPCResponse{Type: VaultIPCGetItems, Success: false, Error: "invalid request: " + err.Error()}
	}

	m.mu.RLock()
	session, ok := m.sessions[req.VaultHeaderID]
	m.mu.RUnlock()

	if !ok || session.Locked {
		return VaultIPCResponse{Type: VaultIPCGetItems, Success: false, Error: "vault not unlocked"}
	}

	session.LastAccess = time.Now()

	items := make([]DecryptedItem, 0, len(session.Items))
	for _, item := range session.Items {
		if item.DeletedAt != nil {
			continue
		}
		data, err := passwordvault.DecryptItem(session.VEK, item.Ciphertext, item.Nonce, item.WrappedKey)
		if err != nil {
			continue
		}
		// Apply search filter
		if req.Search != "" {
			match := false
			if containsIgnoreCase(item.Title, req.Search) ||
				containsIgnoreCase(data.Username, req.Search) ||
				containsIgnoreCase(data.URL, req.Search) ||
				containsIgnoreCase(data.Notes, req.Search) {
				match = true
			}
			if !match {
				continue
			}
		}
		// Apply type filter
		if req.TypeFilter != "" && item.Type != passwordvault.ItemType(req.TypeFilter) {
			continue
		}
		items = append(items, DecryptedItem{
			ID:           item.ID,
			Type:         item.Type,
			Title:        item.Title,
			Username:     data.Username,
			Password:     data.Password,
			URL:          data.URL,
			TOTPSecret:   data.TOTPSecret,
			Notes:        data.Notes,
			Card:         data.Card,
			Identity:     data.Identity,
			CustomFields: data.CustomFields,
			CreatedAt:    item.CreatedAt,
			UpdatedAt:    item.UpdatedAt,
		})
	}

	respPayload, _ := json.Marshal(GetItemsResponse{Items: items})
	return VaultIPCResponse{Type: VaultIPCGetItems, Success: true, Payload: respPayload}
}

func containsIgnoreCase(s, substr string) bool {
	if len(substr) == 0 {
		return true
	}
	for i := 0; i <= len(s)-len(substr); i++ {
		match := true
		for j := 0; j < len(substr); j++ {
			c1 := s[i+j]
			c2 := substr[j]
			if c1 >= 'A' && c1 <= 'Z' {
				c1 += 'a' - 'A'
			}
			if c2 >= 'A' && c2 <= 'Z' {
				c2 += 'a' - 'A'
			}
			if c1 != c2 {
				match = false
				break
			}
		}
		if match {
			return true
		}
	}
	return false
}

func (m *VaultManager) handleAddItem(ctx context.Context, payload json.RawMessage) VaultIPCResponse {
	var req AddItemRequest
	if err := json.Unmarshal(payload, &req); err != nil {
		return VaultIPCResponse{Type: VaultIPCAddItem, Success: false, Error: "invalid request: " + err.Error()}
	}

	m.mu.RLock()
	session, ok := m.sessions[req.VaultHeaderID]
	m.mu.RUnlock()

	if !ok || session.Locked {
		return VaultIPCResponse{Type: VaultIPCAddItem, Success: false, Error: "vault not unlocked"}
	}

	// Generate item ID
	itemID, err := generateUUID()
	if err != nil {
		return VaultIPCResponse{Type: VaultIPCAddItem, Success: false, Error: "generate item ID: " + err.Error()}
	}

	// Encrypt item
	ciphertext, nonce, wrappedKey, err := passwordvault.EncryptItem(session.VEK, req.ItemData)
	if err != nil {
		return VaultIPCResponse{Type: VaultIPCAddItem, Success: false, Error: "encrypt item: " + err.Error()}
	}

	now := time.Now().Unix()
	item := &passwordvault.VaultItem{
		ID:            itemID,
		VaultHeaderID: req.VaultHeaderID,
		Type:          req.Type,
		Title:         req.Title,
		Ciphertext:    ciphertext,
		Nonce:         nonce,
		WrappedKey:    wrappedKey,
		SyncVersion:   session.VaultHeader.SyncVersion + 1,
		CreatedAt:     now,
		UpdatedAt:     now,
	}

	session.Items[itemID] = item
	session.VaultHeader.SyncVersion++
	session.VaultHeader.UpdatedAt = now

	// Save to local cache
	if err := m.saveLocalCache(session); err != nil {
		return VaultIPCResponse{Type: VaultIPCAddItem, Success: false, Error: "save local cache: " + err.Error()}
	}

	// Decrypt for response
	data, _ := passwordvault.DecryptItem(session.VEK, ciphertext, nonce, wrappedKey)
	respPayload, _ := json.Marshal(AddItemResponse{
		Item: DecryptedItem{
			ID:           itemID,
			Type:         req.Type,
			Title:        req.Title,
			Username:     data.Username,
			Password:     data.Password,
			URL:          data.URL,
			TOTPSecret:   data.TOTPSecret,
			Notes:        data.Notes,
			Card:         data.Card,
			Identity:     data.Identity,
			CustomFields: data.CustomFields,
			CreatedAt:    now,
			UpdatedAt:    now,
		},
	})
	return VaultIPCResponse{Type: VaultIPCAddItem, Success: true, Payload: respPayload}
}

func (m *VaultManager) handleUpdateItem(ctx context.Context, payload json.RawMessage) VaultIPCResponse {
	var req UpdateItemRequest
	if err := json.Unmarshal(payload, &req); err != nil {
		return VaultIPCResponse{Type: VaultIPCUpdateItem, Success: false, Error: "invalid request: " + err.Error()}
	}

	m.mu.RLock()
	session, ok := m.sessions[req.VaultHeaderID]
	m.mu.RUnlock()

	if !ok || session.Locked {
		return VaultIPCResponse{Type: VaultIPCUpdateItem, Success: false, Error: "vault not unlocked"}
	}

	item, ok := session.Items[req.ItemID]
	if !ok || item.DeletedAt != nil {
		return VaultIPCResponse{Type: VaultIPCUpdateItem, Success: false, Error: "item not found"}
	}

	// Decrypt current item to merge with updates
	currentData, err := passwordvault.DecryptItem(session.VEK, item.Ciphertext, item.Nonce, item.WrappedKey)
	if err != nil {
		return VaultIPCResponse{Type: VaultIPCUpdateItem, Success: false, Error: "decrypt current item: " + err.Error()}
	}

	// Merge updates
	newData := currentData
	if req.Title != "" {
		item.Title = req.Title
	}
	if req.ItemData.Username != "" {
		newData.Username = req.ItemData.Username
	}
	if req.ItemData.Password != "" {
		newData.Password = req.ItemData.Password
	}
	if req.ItemData.URL != "" {
		newData.URL = req.ItemData.URL
	}
	if req.ItemData.TOTPSecret != "" {
		newData.TOTPSecret = req.ItemData.TOTPSecret
	}
	if req.ItemData.Notes != "" {
		newData.Notes = req.ItemData.Notes
	}
	if req.ItemData.Card != nil {
		newData.Card = req.ItemData.Card
	}
	if req.ItemData.Identity != nil {
		newData.Identity = req.ItemData.Identity
	}
	if req.ItemData.CustomFields != nil {
		newData.CustomFields = req.ItemData.CustomFields
	}

	// Re-encrypt
	ciphertext, nonce, wrappedKey, err := passwordvault.EncryptItem(session.VEK, newData)
	if err != nil {
		return VaultIPCResponse{Type: VaultIPCUpdateItem, Success: false, Error: "encrypt item: " + err.Error()}
	}

	now := time.Now().Unix()
	item.Ciphertext = ciphertext
	item.Nonce = nonce
	item.WrappedKey = wrappedKey
	item.SyncVersion = session.VaultHeader.SyncVersion + 1
	item.UpdatedAt = now

	session.VaultHeader.SyncVersion++
	session.VaultHeader.UpdatedAt = now

	// Save to local cache
	if err := m.saveLocalCache(session); err != nil {
		return VaultIPCResponse{Type: VaultIPCUpdateItem, Success: false, Error: "save local cache: " + err.Error()}
	}

	respPayload, _ := json.Marshal(UpdateItemResponse{
		Item: DecryptedItem{
			ID:           item.ID,
			Type:         item.Type,
			Title:        item.Title,
			Username:     newData.Username,
			Password:     newData.Password,
			URL:          newData.URL,
			TOTPSecret:   newData.TOTPSecret,
			Notes:        newData.Notes,
			Card:         newData.Card,
			Identity:     newData.Identity,
			CustomFields: newData.CustomFields,
			CreatedAt:    item.CreatedAt,
			UpdatedAt:    now,
		},
	})
	return VaultIPCResponse{Type: VaultIPCUpdateItem, Success: true, Payload: respPayload}
}

func (m *VaultManager) handleDeleteItem(ctx context.Context, payload json.RawMessage) VaultIPCResponse {
	var req DeleteItemRequest
	if err := json.Unmarshal(payload, &req); err != nil {
		return VaultIPCResponse{Type: VaultIPCDeleteItem, Success: false, Error: "invalid request: " + err.Error()}
	}

	m.mu.RLock()
	session, ok := m.sessions[req.VaultHeaderID]
	m.mu.RUnlock()

	if !ok || session.Locked {
		return VaultIPCResponse{Type: VaultIPCDeleteItem, Success: false, Error: "vault not unlocked"}
	}

	item, ok := session.Items[req.ItemID]
	if !ok || item.DeletedAt != nil {
		return VaultIPCResponse{Type: VaultIPCDeleteItem, Success: false, Error: "item not found"}
	}

	now := time.Now().Unix()
	deletedAt := now
	item.DeletedAt = &deletedAt
	item.SyncVersion = session.VaultHeader.SyncVersion + 1
	item.UpdatedAt = now

	session.VaultHeader.SyncVersion++
	session.VaultHeader.UpdatedAt = now

	// Save to local cache
	if err := m.saveLocalCache(session); err != nil {
		return VaultIPCResponse{Type: VaultIPCDeleteItem, Success: false, Error: "save local cache: " + err.Error()}
	}

	respPayload, _ := json.Marshal(DeleteItemResponse{Deleted: true})
	return VaultIPCResponse{Type: VaultIPCDeleteItem, Success: true, Payload: respPayload}
}

func (m *VaultManager) handleSync(ctx context.Context, payload json.RawMessage) VaultIPCResponse {
	var req SyncRequest
	if err := json.Unmarshal(payload, &req); err != nil {
		return VaultIPCResponse{Type: VaultIPCSync, Success: false, Error: "invalid request: " + err.Error()}
	}

	m.mu.RLock()
	session, ok := m.sessions[req.VaultHeaderID]
	m.mu.RUnlock()

	if !ok || session.Locked {
		return VaultIPCResponse{Type: VaultIPCSync, Success: false, Error: "vault not unlocked"}
	}

	// Pull from server
	pulledItems, pulledHeader, err := m.client.PullVault(ctx, req.VaultHeaderID, session.VaultHeader.SyncVersion)
	if err != nil {
		return VaultIPCResponse{Type: VaultIPCSync, Success: false, Error: "pull vault: " + err.Error()}
	}

	pushedCount := 0
	pulledCount := 0
	conflictCount := 0

	// Merge pulled items
	for _, pulledItem := range pulledItems {
		localItem, exists := session.Items[pulledItem.ID]
		if !exists {
			// New item from server
			session.Items[pulledItem.ID] = pulledItem
			pulledCount++
		} else if pulledItem.SyncVersion > localItem.SyncVersion {
			// Server version newer
			session.Items[pulledItem.ID] = pulledItem
			pulledCount++
		} else if localItem.SyncVersion > pulledItem.SyncVersion {
			// Local version newer - will be pushed
		} else {
			// Same version - check if content differs (conflict)
			if !itemsEqual(localItem, pulledItem) {
				conflictCount++
				// Last writer wins: keep local (will be pushed)
			}
		}
	}

	// Push local changes to server
	var toPush []*passwordvault.VaultItem
	for _, item := range session.Items {
		if item.SyncVersion > session.VaultHeader.SyncVersion {
			toPush = append(toPush, item)
		}
	}

	if len(toPush) > 0 {
		if err := m.client.PushVault(ctx, req.VaultHeaderID, toPush, session.VaultHeader); err != nil {
			return VaultIPCResponse{Type: VaultIPCSync, Success: false, Error: "push vault: " + err.Error()}
		}
		pushedCount = len(toPush)
	}

	// Update header with server version
	if pulledHeader != nil {
		session.VaultHeader.SyncVersion = pulledHeader.SyncVersion
	}

	// Save local cache
	if err := m.saveLocalCache(session); err != nil {
		return VaultIPCResponse{Type: VaultIPCSync, Success: false, Error: "save local cache: " + err.Error()}
	}

	respPayload, _ := json.Marshal(SyncResponse{
		Synced:        true,
		PushedCount:   pushedCount,
		PulledCount:   pulledCount,
		ConflictCount: conflictCount,
		ServerVersion: session.VaultHeader.SyncVersion,
	})
	return VaultIPCResponse{Type: VaultIPCSync, Success: true, Payload: respPayload}
}

func itemsEqual(a, b *passwordvault.VaultItem) bool {
	if a.Title != b.Title || a.Type != b.Type {
		return false
	}
	if len(a.Ciphertext) != len(b.Ciphertext) {
		return false
	}
	for i := range a.Ciphertext {
		if a.Ciphertext[i] != b.Ciphertext[i] {
			return false
		}
	}
	return true
}

func (m *VaultManager) handleRecoveryUnlock(ctx context.Context, payload json.RawMessage) VaultIPCResponse {
	var req RecoveryUnlockRequest
	if err := json.Unmarshal(payload, &req); err != nil {
		return VaultIPCResponse{Type: VaultIPCRecoveryUnlock, Success: false, Error: "invalid request: " + err.Error()}
	}

	if req.RecoveryKey == "" {
		return VaultIPCResponse{Type: VaultIPCRecoveryUnlock, Success: false, Error: "recovery key required"}
	}
	if req.VaultType != "personal" && req.VaultType != "client" {
		return VaultIPCResponse{Type: VaultIPCRecoveryUnlock, Success: false, Error: "vault_type must be 'personal' or 'client'"}
	}
	if req.VaultType == "client" && req.ClientID == "" {
		return VaultIPCResponse{Type: VaultIPCRecoveryUnlock, Success: false, Error: "client_id required for client vault"}
	}

	// Load vault header
	vaultHeader, err := m.loadVaultHeader(ctx, req.VaultType, req.ClientID)
	if err != nil {
		return VaultIPCResponse{Type: VaultIPCRecoveryUnlock, Success: false, Error: "load vault header: " + err.Error()}
	}

	if len(vaultHeader.RecoveryWrappedVEK) == 0 {
		return VaultIPCResponse{Type: VaultIPCRecoveryUnlock, Success: false, Error: "recovery key not set up for this vault"}
	}

	// Derive master key from recovery key
	masterKey, err := passwordvault.DeriveRecoveryMasterKey([]byte(req.RecoveryKey), m.deviceKey, vaultHeader.Argon2Params)
	if err != nil {
		return VaultIPCResponse{Type: VaultIPCRecoveryUnlock, Success: false, Error: "derive recovery master key: " + err.Error()}
	}

	// Unwrap VEK
	vek, err := passwordvault.UnwrapKey(masterKey, vaultHeader.RecoveryWrappedVEK)
	if err != nil {
		return VaultIPCResponse{Type: VaultIPCRecoveryUnlock, Success: false, Error: "unwrap VEK: invalid recovery key"}
	}

	// Load items
	items, err := m.loadLocalItems(vaultHeader.ID)
	if err != nil {
		items, vaultHeader, err = m.client.PullVault(ctx, vaultHeader.ID, 0)
		if err != nil {
			return VaultIPCResponse{Type: VaultIPCRecoveryUnlock, Success: false, Error: "pull vault: " + err.Error()}
		}
	}

	// Decrypt items
	decryptedItems := make([]DecryptedItem, 0, len(items))
	itemMap := make(map[string]*passwordvault.VaultItem, len(items))
	for _, item := range items {
		if item.DeletedAt != nil {
			continue
		}
		data, err := passwordvault.DecryptItem(vek, item.Ciphertext, item.Nonce, item.WrappedKey)
		if err != nil {
			continue
		}
		decryptedItems = append(decryptedItems, DecryptedItem{
			ID:           item.ID,
			Type:         item.Type,
			Title:        item.Title,
			Username:     data.Username,
			Password:     data.Password,
			URL:          data.URL,
			TOTPSecret:   data.TOTPSecret,
			Notes:        data.Notes,
			Card:         data.Card,
			Identity:     data.Identity,
			CustomFields: data.CustomFields,
			CreatedAt:    item.CreatedAt,
			UpdatedAt:    item.UpdatedAt,
		})
		itemMap[item.ID] = item
	}

	// Create session
	session := &VaultSession{
		VaultHeader: vaultHeader,
		VEK:         vek,
		Items:       itemMap,
		Locked:      false,
		LastAccess:  time.Now(),
	}
	m.mu.Lock()
	m.sessions[vaultHeader.ID] = session
	m.mu.Unlock()

	// Report recovery use to server (audit)
	_ = m.client.ReportRecoveryUse(ctx, vaultHeader.ID)

	respPayload, _ := json.Marshal(RecoveryUnlockResponse{
		VaultHeaderID: vaultHeader.ID,
		Items:         decryptedItems,
	})
	return VaultIPCResponse{Type: VaultIPCRecoveryUnlock, Success: true, Payload: respPayload}
}

func (m *VaultManager) handleChangeMasterKey(ctx context.Context, payload json.RawMessage) VaultIPCResponse {
	var req ChangeMasterKeyRequest
	if err := json.Unmarshal(payload, &req); err != nil {
		return VaultIPCResponse{Type: VaultIPCChangeMasterKey, Success: false, Error: "invalid request: " + err.Error()}
	}

	m.mu.RLock()
	session, ok := m.sessions[req.VaultHeaderID]
	m.mu.RUnlock()

	if !ok || session.Locked {
		return VaultIPCResponse{Type: VaultIPCChangeMasterKey, Success: false, Error: "vault not unlocked"}
	}

	// Verify current password by deriving master key and unwrapping VEK
	masterKey, err := passwordvault.DeriveMasterKey(req.CurrentPassword, m.deviceKey, session.VaultHeader.MasterKeySalt[:], session.VaultHeader.Argon2Params)
	if err != nil {
		return VaultIPCResponse{Type: VaultIPCChangeMasterKey, Success: false, Error: "derive master key: " + err.Error()}
	}

	// Check if current password is correct
	_, err = passwordvault.UnwrapKey(masterKey, session.VaultHeader.WrappedVEK)
	if err != nil {
		return VaultIPCResponse{Type: VaultIPCChangeMasterKey, Success: false, Error: "current master password incorrect"}
	}

	// Generate new salt
	newSalt, err := passwordvault.GenerateMasterKeySalt()
	if err != nil {
		return VaultIPCResponse{Type: VaultIPCChangeMasterKey, Success: false, Error: "generate salt: " + err.Error()}
	}

	// Derive new master key
	newMasterKey, err := passwordvault.DeriveMasterKey(req.NewPassword, m.deviceKey, newSalt, session.VaultHeader.Argon2Params)
	if err != nil {
		return VaultIPCResponse{Type: VaultIPCChangeMasterKey, Success: false, Error: "derive new master key: " + err.Error()}
	}

	// Re-wrap VEK with new master key
	newWrappedVEK, err := passwordvault.WrapKey(newMasterKey, session.VEK)
	if err != nil {
		return VaultIPCResponse{Type: VaultIPCChangeMasterKey, Success: false, Error: "wrap VEK: " + err.Error()}
	}

	// Re-wrap recovery VEK if exists
	var newRecoveryWrappedVEK []byte
	if len(session.VaultHeader.RecoveryWrappedVEK) > 0 {
		// Note: recovery key unchanged, so recovery_wrapped_vek stays the same
		// In v2 we could support changing recovery key too
		newRecoveryWrappedVEK = session.VaultHeader.RecoveryWrappedVEK
	}

	// Update header
	copy(session.VaultHeader.MasterKeySalt[:], newSalt)
	session.VaultHeader.WrappedVEK = newWrappedVEK
	session.VaultHeader.RecoveryWrappedVEK = newRecoveryWrappedVEK
	session.VaultHeader.SyncVersion++
	session.VaultHeader.UpdatedAt = time.Now().Unix()

	// Save to local cache
	if err := m.saveLocalCache(session); err != nil {
		return VaultIPCResponse{Type: VaultIPCChangeMasterKey, Success: false, Error: "save local cache: " + err.Error()}
	}

	// Push to server
	if err := m.client.PushVault(ctx, req.VaultHeaderID, nil, session.VaultHeader); err != nil {
		return VaultIPCResponse{Type: VaultIPCChangeMasterKey, Success: false, Error: "push vault header: " + err.Error()}
	}

	respPayload, _ := json.Marshal(ChangeMasterKeyResponse{Success: true})
	return VaultIPCResponse{Type: VaultIPCChangeMasterKey, Success: true, Payload: respPayload}
}

func (m *VaultManager) handleGetStatus(payload json.RawMessage) VaultIPCResponse {
	var req GetStatusRequest
	if err := json.Unmarshal(payload, &req); err != nil {
		return VaultIPCResponse{Type: VaultIPCGetStatus, Success: false, Error: "invalid request: " + err.Error()}
	}

	m.mu.RLock()
	defer m.mu.RUnlock()

	// Return status of first session (for now)
	for _, session := range m.sessions {
		itemCount := 0
		for _, item := range session.Items {
			if item.DeletedAt == nil {
				itemCount++
			}
		}
		respPayload, _ := json.Marshal(GetStatusResponse{
			Locked:        session.Locked,
			VaultHeaderID: session.VaultHeader.ID,
			LastSyncAt:    session.LastAccess.Unix(),
			ItemCount:     itemCount,
		})
		return VaultIPCResponse{Type: VaultIPCGetStatus, Success: true, Payload: respPayload}
	}

	respPayload, _ := json.Marshal(GetStatusResponse{
		Locked:    true,
		ItemCount: 0,
	})
	return VaultIPCResponse{Type: VaultIPCGetStatus, Success: true, Payload: respPayload}
}

func (m *VaultManager) loadOrCreateVaultHeader(ctx context.Context, vaultType, clientID string) (*passwordvault.VaultHeader, error) {
	// Try local cache first
	header, err := m.loadLocalVaultHeader(vaultType, clientID)
	if err == nil {
		return header, nil
	}

	// Pull from server
	if vaultType == "client" {
		// For client vault, we need to find the shared vault header for this client
		_, header, err = m.client.PullVault(ctx, "", 0) // Will need proper vault header ID lookup
		if err != nil {
			return nil, err
		}
		return header, nil
	}

	// Personal vault - pull by tenant ID
	_, header, err = m.client.PullVault(ctx, "", 0)
	if err != nil {
		return nil, err
	}
	return header, nil
}

func (m *VaultManager) loadVaultHeader(ctx context.Context, vaultType, clientID string) (*passwordvault.VaultHeader, error) {
	// Similar to loadOrCreate but doesn't create
	return m.loadLocalVaultHeader(vaultType, clientID)
}

func (m *VaultManager) loadLocalVaultHeader(vaultType, clientID string) (*passwordvault.VaultHeader, error) {
	cachePath := m.getCachePath(vaultType, clientID)
	// #nosec G304 -- cachePath is constructed from validated dataDir and fixed filename pattern.
	data, err := os.ReadFile(cachePath)
	if err != nil {
		return nil, err
	}

	var cache LocalVaultCache
	if err := json.Unmarshal(data, &cache); err != nil {
		return nil, err
	}
	return cache.VaultHeader, nil
}

func (m *VaultManager) loadLocalItems(vaultHeaderID string) ([]*passwordvault.VaultItem, error) {
	// For now, return empty - will be populated from server
	// In a full implementation, we'd have a local item cache per vault header
	return nil, errors.New("no local item cache")
}

func (m *VaultManager) saveLocalCache(session *VaultSession) error {
	cache := LocalVaultCache{
		VaultHeader: session.VaultHeader,
		Items:       make([]*passwordvault.VaultItem, 0, len(session.Items)),
		UpdatedAt:   time.Now(),
	}
	for _, item := range session.Items {
		cache.Items = append(cache.Items, item)
	}

	data, err := json.Marshal(cache)
	if err != nil {
		return err
	}

	cachePath := m.getCachePathFromHeader(session.VaultHeader)
	// Write atomically
	tmpPath := cachePath + ".tmp"
	if err := os.WriteFile(tmpPath, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmpPath, cachePath)
}

func (m *VaultManager) getCachePath(vaultType, clientID string) string {
	var name string
	if vaultType == "client" {
		name = "vault_client_" + clientID + ".json"
	} else {
		name = "vault_personal.json"
	}
	return filepath.Join(m.dataDir, name)
}

func (m *VaultManager) getCachePathFromHeader(header *passwordvault.VaultHeader) string {
	if header.ClientID != "" {
		return m.getCachePath("client", header.ClientID)
	}
	return m.getCachePath("personal", "")
}

func generateUUID() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	b[6] = (b[6] & 0x0f) | 0x40 // Version 4
	b[8] = (b[8] & 0x3f) | 0x80 // Variant 10
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16]), nil
}
