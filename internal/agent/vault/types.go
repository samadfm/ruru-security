// SPDX-License-Identifier: AGPL-3.0-only
package vault

import (
	"context"
	"encoding/json"
	"sync"
	"time"

	"github.com/ruru-security/ruru/internal/agent/state"
	"github.com/ruru-security/ruru/internal/passwordvault"
)

// VaultIPCMessageType represents the type of vault IPC message.
type VaultIPCMessageType string

const (
	VaultIPCUnlock          VaultIPCMessageType = "vault.unlock"
	VaultIPCLock            VaultIPCMessageType = "vault.lock"
	VaultIPCGetItems        VaultIPCMessageType = "vault.get_items"
	VaultIPCAddItem         VaultIPCMessageType = "vault.add_item"
	VaultIPCUpdateItem      VaultIPCMessageType = "vault.update_item"
	VaultIPCDeleteItem      VaultIPCMessageType = "vault.delete_item"
	VaultIPCSync            VaultIPCMessageType = "vault.sync"
	VaultIPCRecoveryUnlock  VaultIPCMessageType = "vault.recovery_unlock"
	VaultIPCChangeMasterKey VaultIPCMessageType = "vault.change_master_key"
	VaultIPCGetStatus       VaultIPCMessageType = "vault.get_status"
)

// VaultIPCRequest represents a request from tray to agent.
type VaultIPCRequest struct {
	Type    VaultIPCMessageType `json:"type"`
	Payload json.RawMessage     `json:"payload,omitempty"`
}

// VaultIPCResponse represents a response from agent to tray.
type VaultIPCResponse struct {
	Type    VaultIPCMessageType `json:"type"`
	Success bool                `json:"success"`
	Payload json.RawMessage     `json:"payload,omitempty"`
	Error   string              `json:"error,omitempty"`
}

// UnlockRequest payload for vault.unlock.
type UnlockRequest struct {
	MasterPassword string `json:"master_password"`
	VaultType      string `json:"vault_type"`          // "personal" or "client"
	ClientID       string `json:"client_id,omitempty"` // required for client vault
}

// UnlockResponse payload for vault.unlock response.
type UnlockResponse struct {
	VaultHeaderID string          `json:"vault_header_id"`
	Items         []DecryptedItem `json:"items"`
	Locked        bool            `json:"locked"`
}

// LockRequest payload for vault.lock (empty).
type LockRequest struct{}

// LockResponse payload for vault.lock response.
type LockResponse struct {
	Locked bool `json:"locked"`
}

// GetItemsRequest payload for vault.get_items.
type GetItemsRequest struct {
	VaultHeaderID string `json:"vault_header_id"`
	Search        string `json:"search,omitempty"`
	TypeFilter    string `json:"type_filter,omitempty"`
}

// GetItemsResponse payload for vault.get_items response.
type GetItemsResponse struct {
	Items []DecryptedItem `json:"items"`
}

// DecryptedItem represents a decrypted vault item for the tray.
type DecryptedItem struct {
	ID           string                      `json:"id"`
	Type         passwordvault.ItemType      `json:"type"`
	Title        string                      `json:"title"`
	Username     string                      `json:"username,omitempty"`
	Password     string                      `json:"password,omitempty"`
	URL          string                      `json:"url,omitempty"`
	TOTPSecret   string                      `json:"totp_secret,omitempty"`
	Notes        string                      `json:"notes,omitempty"`
	Card         *passwordvault.CardData     `json:"card,omitempty"`
	Identity     *passwordvault.IdentityData `json:"identity,omitempty"`
	CustomFields map[string]string           `json:"custom_fields,omitempty"`
	CreatedAt    int64                       `json:"created_at"`
	UpdatedAt    int64                       `json:"updated_at"`
}

// AddItemRequest payload for vault.add_item.
type AddItemRequest struct {
	VaultHeaderID string                 `json:"vault_header_id"`
	Type          passwordvault.ItemType `json:"type"`
	Title         string                 `json:"title"`
	ItemData      passwordvault.ItemData `json:"item_data"`
}

// AddItemResponse payload for vault.add_item response.
type AddItemResponse struct {
	Item DecryptedItem `json:"item"`
}

// UpdateItemRequest payload for vault.update_item.
type UpdateItemRequest struct {
	VaultHeaderID string                 `json:"vault_header_id"`
	ItemID        string                 `json:"item_id"`
	Title         string                 `json:"title,omitempty"`
	ItemData      passwordvault.ItemData `json:"item_data,omitempty"`
}

// UpdateItemResponse payload for vault.update_item response.
type UpdateItemResponse struct {
	Item DecryptedItem `json:"item"`
}

// DeleteItemRequest payload for vault.delete_item.
type DeleteItemRequest struct {
	VaultHeaderID string `json:"vault_header_id"`
	ItemID        string `json:"item_id"`
}

// DeleteItemResponse payload for vault.delete_item response.
type DeleteItemResponse struct {
	Deleted bool `json:"deleted"`
}

// SyncRequest payload for vault.sync.
type SyncRequest struct {
	VaultHeaderID string `json:"vault_header_id"`
	ForceFull     bool   `json:"force_full,omitempty"`
}

// SyncResponse payload for vault.sync response.
type SyncResponse struct {
	Synced        bool   `json:"synced"`
	PushedCount   int    `json:"pushed_count"`
	PulledCount   int    `json:"pulled_count"`
	ConflictCount int    `json:"conflict_count"`
	ServerVersion uint64 `json:"server_version"`
}

// RecoveryUnlockRequest payload for vault.recovery_unlock.
type RecoveryUnlockRequest struct {
	RecoveryKey string `json:"recovery_key"`
	VaultType   string `json:"vault_type"` // "personal" or "client"
	ClientID    string `json:"client_id,omitempty"`
}

// RecoveryUnlockResponse payload for vault.recovery_unlock response.
type RecoveryUnlockResponse struct {
	VaultHeaderID string          `json:"vault_header_id"`
	Items         []DecryptedItem `json:"items"`
}

// ChangeMasterKeyRequest payload for vault.change_master_key.
type ChangeMasterKeyRequest struct {
	VaultHeaderID   string `json:"vault_header_id"`
	CurrentPassword string `json:"current_password"`
	NewPassword     string `json:"new_password"`
}

// ChangeMasterKeyResponse payload for vault.change_master_key response.
type ChangeMasterKeyResponse struct {
	Success bool `json:"success"`
}

// GetStatusRequest payload for vault.get_status (empty).
type GetStatusRequest struct{}

// GetStatusResponse payload for vault.get_status response.
type GetStatusResponse struct {
	Locked        bool   `json:"locked"`
	VaultHeaderID string `json:"vault_header_id,omitempty"`
	LastSyncAt    int64  `json:"last_sync_at,omitempty"`
	ItemCount     int    `json:"item_count"`
}

// LocalVaultCache represents the encrypted vault cache stored on disk.
type LocalVaultCache struct {
	VaultHeader *passwordvault.VaultHeader `json:"vault_header"`
	Items       []*passwordvault.VaultItem `json:"items"`
	UpdatedAt   time.Time                  `json:"updated_at"`
}

// VaultManager manages the vault state for a user session.
type VaultManager struct {
	mu          sync.RWMutex
	dataDir     string
	deviceKey   []byte
	deviceKeyID string
	identity    *state.Identity
	client      VaultClient
	sessions    map[string]*VaultSession // vault_header_id -> session
}

type VaultSession struct {
	VaultHeader *passwordvault.VaultHeader
	VEK         []byte
	Items       map[string]*passwordvault.VaultItem // item_id -> item
	Locked      bool
	LastAccess  time.Time
}

type VaultClient interface {
	PullVault(ctx context.Context, vaultHeaderID string, since uint64) ([]*passwordvault.VaultItem, *passwordvault.VaultHeader, error)
	PushVault(ctx context.Context, vaultHeaderID string, items []*passwordvault.VaultItem, header *passwordvault.VaultHeader) error
	ReportRecoveryUse(ctx context.Context, vaultHeaderID string) error
}
