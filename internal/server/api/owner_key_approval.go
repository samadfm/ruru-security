// SPDX-License-Identifier: AGPL-3.0-only
package api

import (
	"crypto/rand"
	"crypto/subtle"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/ruru-security/ruru/internal/server/auth"
)

// OwnerKeyApprovalTTL is how long an owner-confirmed pending root approval
// waits for the user on the computer to click Approve in the Ruru tray.
const OwnerKeyApprovalTTL = 15 * time.Minute

const maxPendingOwnerKeyApprovals = 10000

// ErrOwnerKeyApprovalNotFound is returned when no matching, active pending
// owner-key approval exists for the device and request ID.
var ErrOwnerKeyApprovalNotFound = errors.New("owner key approval not found or expired")

// OwnerKeyApprovalRequest records an owner-passkey-confirmed request to pin
// the installation's owner passkey roots onto one specific device after the
// local user also clicks Approve in the tray.
type OwnerKeyApprovalRequest struct {
	RequestID    string    `json:"request_id"`
	TenantID     string    `json:"tenant_id"`
	DeviceID     string    `json:"device_id"`
	OwnerAdminID string    `json:"-"`
	OwnerEmail   string    `json:"-"`
	CreatedAt    time.Time `json:"created_at"`
	ExpiresAt    time.Time `json:"expires_at"`
}

// OwnerKeyApprovalStore holds short-lived, single-use, device-bound owner key
// approval requests in memory. Keys are never stored here.
type OwnerKeyApprovalStore struct {
	mu      sync.Mutex
	pending map[string]OwnerKeyApprovalRequest // key: tenantID + ":" + deviceID
}

// NewOwnerKeyApprovalStore creates an empty OwnerKeyApprovalStore.
func NewOwnerKeyApprovalStore() *OwnerKeyApprovalStore {
	return &OwnerKeyApprovalStore{
		pending: make(map[string]OwnerKeyApprovalRequest),
	}
}

func ownerKeyApprovalKey(tenantID, deviceID string) string {
	return strings.TrimSpace(tenantID) + ":" + strings.TrimSpace(deviceID)
}

func newOwnerKeyRequestID() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x",
		b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

func (s *OwnerKeyApprovalStore) pruneLocked(now time.Time) {
	for k, v := range s.pending {
		if !now.Before(v.ExpiresAt) {
			delete(s.pending, k)
		}
	}
}

// Create records a new owner-confirmed pending approval for one device,
// replacing any earlier pending request for that same device.
func (s *OwnerKeyApprovalStore) Create(tenantID, deviceID, ownerAdminID, ownerEmail string, now time.Time) OwnerKeyApprovalRequest {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.pending == nil {
		s.pending = make(map[string]OwnerKeyApprovalRequest)
	}
	nowUTC := now.UTC()
	s.pruneLocked(nowUTC)
	if len(s.pending) >= maxPendingOwnerKeyApprovals {
		for k := range s.pending {
			delete(s.pending, k)
			if len(s.pending) < maxPendingOwnerKeyApprovals {
				break
			}
		}
	}
	req := OwnerKeyApprovalRequest{
		RequestID:    newOwnerKeyRequestID(),
		TenantID:     strings.TrimSpace(tenantID),
		DeviceID:     strings.TrimSpace(deviceID),
		OwnerAdminID: strings.TrimSpace(ownerAdminID),
		OwnerEmail:   strings.TrimSpace(ownerEmail),
		CreatedAt:    nowUTC,
		ExpiresAt:    nowUTC.Add(OwnerKeyApprovalTTL),
	}
	s.pending[ownerKeyApprovalKey(req.TenantID, req.DeviceID)] = req
	return req
}

// PendingForDevice returns the active pending request for (tenantID, deviceID), if any.
func (s *OwnerKeyApprovalStore) PendingForDevice(tenantID, deviceID string, now time.Time) (OwnerKeyApprovalRequest, bool) {
	if s == nil {
		return OwnerKeyApprovalRequest{}, false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	nowUTC := now.UTC()
	k := ownerKeyApprovalKey(tenantID, deviceID)
	req, ok := s.pending[k]
	if !ok {
		return OwnerKeyApprovalRequest{}, false
	}
	if !nowUTC.Before(req.ExpiresAt) {
		delete(s.pending, k)
		return OwnerKeyApprovalRequest{}, false
	}
	return req, true
}

// HasPending reports whether (tenantID, deviceID) has an unexpired pending approval.
func (s *OwnerKeyApprovalStore) HasPending(tenantID, deviceID string, now time.Time) bool {
	_, ok := s.PendingForDevice(tenantID, deviceID, now)
	return ok
}

// ConsumeOnTrayApprove atomically verifies and consumes the pending approval
// for (tenantID, deviceID, requestID). Once consumed, it cannot be replayed.
func (s *OwnerKeyApprovalStore) ConsumeOnTrayApprove(tenantID, deviceID, requestID string, now time.Time) (OwnerKeyApprovalRequest, error) {
	if s == nil {
		return OwnerKeyApprovalRequest{}, ErrOwnerKeyApprovalNotFound
	}
	rid := strings.TrimSpace(requestID)
	if rid == "" {
		return OwnerKeyApprovalRequest{}, ErrOwnerKeyApprovalNotFound
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	nowUTC := now.UTC()
	k := ownerKeyApprovalKey(tenantID, deviceID)
	req, ok := s.pending[k]
	if !ok {
		return OwnerKeyApprovalRequest{}, ErrOwnerKeyApprovalNotFound
	}
	if !nowUTC.Before(req.ExpiresAt) {
		delete(s.pending, k)
		return OwnerKeyApprovalRequest{}, ErrOwnerKeyApprovalNotFound
	}
	if subtle.ConstantTimeCompare([]byte(req.RequestID), []byte(rid)) != 1 {
		return OwnerKeyApprovalRequest{}, ErrOwnerKeyApprovalNotFound
	}
	delete(s.pending, k)
	return req, nil
}

// handleRequestOwnerKeyApproval lets the installation owner confirm with a
// passkey step-up that one specific device may receive the pinned owner roots
// once the user on that computer also clicks Approve in the Ruru tray.
func (s *Server) handleRequestOwnerKeyApproval(w http.ResponseWriter, r *http.Request) {
	_, adm, ok := auth.PrincipalFromContext(r.Context())
	if !ok || adm == nil || adm.Role != auth.RoleOwner {
		writeError(w, http.StatusForbidden, "only the owner can approve owner keys")
		return
	}
	var body struct {
		StepUp *auth.ActionStepUpProof `json:"stepup,omitempty"`
	}
	if r.Body != nil && r.ContentLength != 0 {
		if err := decodeJSONStrict(r, &body); err != nil {
			writeError(w, http.StatusBadRequest, "invalid owner key approval payload")
			return
		}
	}
	target := stepUpDeviceActionV1{
		ClientID: strings.TrimSpace(r.PathValue("clientID")),
		DeviceID: strings.TrimSpace(r.PathValue("deviceID")),
	}
	if target.ClientID == "" || target.DeviceID == "" {
		writeError(w, http.StatusBadRequest, "client_id and device_id are required")
		return
	}
	if !s.requireActionStepUp(w, r, StepUpActionOwnerKeyApprove, target, body.StepUp) {
		return
	}
	dev, err := s.deps.Store.GetDevice(r.Context(), target.ClientID, target.DeviceID)
	if err != nil {
		writeError(w, http.StatusNotFound, "device not found")
		return
	}
	if dev.Status != "active" {
		writeError(w, http.StatusConflict, "only active devices can approve owner keys")
		return
	}
	roots, err := s.deps.Store.ListRootAuthenticators(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "could not load owner roots")
		return
	}
	if len(roots) == 0 {
		writeError(w, http.StatusConflict, "register an owner passkey root first")
		return
	}
	now := s.nowUTC()
	req := s.ownerKeyApprovals.Create(dev.TenantID, dev.ID, adm.ID, adm.Email, now)
	_ = s.deps.Store.AppendAudit(r.Context(), AuditEntry{
		ClientID: dev.TenantID,
		Actor:    adm.ID,
		Action:   "device.owner_key_approval.requested",
		Target:   dev.ID,
		Details: map[string]string{
			"device_id":  dev.ID,
			"request_id": req.RequestID,
			"expires_at": req.ExpiresAt.Format(time.RFC3339),
		},
		At: now,
	})
	writeJSON(w, http.StatusOK, map[string]any{
		"pending":    true,
		"request_id": req.RequestID,
		"device_id":  dev.ID,
		"expires_at": req.ExpiresAt.Format(time.RFC3339),
	})
}
