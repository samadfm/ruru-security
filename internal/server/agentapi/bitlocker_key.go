// SPDX-License-Identifier: AGPL-3.0-only
package agentapi

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"regexp"
	"time"
)

// MaxBitLockerKeyBodyBytes caps the escrow request body; a recovery password
// request is far smaller than this.
const MaxBitLockerKeyBodyBytes = 4096

var (
	bitlockerMountRE    = regexp.MustCompile(`^[A-Za-z]:$`)
	bitlockerKeyIDRE    = regexp.MustCompile(`^\{?[0-9A-Fa-f]{8}(-[0-9A-Fa-f]{4}){3}-[0-9A-Fa-f]{12}\}?$`)
	bitlockerPasswordRE = regexp.MustCompile(`^[0-9]{6}(-[0-9]{6}){7}$`)
)

// BitLockerKeyEscrowRequest is posted by an agent after it created a recovery
// password protector and before it starts encryption.
type BitLockerKeyEscrowRequest struct {
	Mount            string `json:"mount"`
	KeyID            string `json:"key_id"`
	RecoveryPassword string `json:"recovery_password"`
}

// BitLockerKeyEscrowFunc stores the recovery password for the device. The
// tenant and device come from the client certificate, never from the body.
type BitLockerKeyEscrowFunc func(ctx context.Context, tenantID, deviceID, mount, keyID, recoveryPassword string) error

// bitlockerKeyUpload receives a BitLocker recovery password from the agent.
// The password is never logged and never echoed back.
func (h *Handler) bitlockerKeyUpload(w http.ResponseWriter, r *http.Request) {
	c, ok := h.authenticate(w, r)
	if !ok {
		return
	}
	if c.status == "pending" {
		diagErrorResponse(w, http.StatusForbidden, "device pending approval")
		return
	}
	if h.OnBitLockerKeyEscrow == nil {
		diagErrorResponse(w, http.StatusServiceUnavailable, "key escrow is not available")
		return
	}

	raw, err := io.ReadAll(io.LimitReader(r.Body, MaxBitLockerKeyBodyBytes+1))
	if err != nil || len(raw) > MaxBitLockerKeyBodyBytes {
		diagErrorResponse(w, http.StatusRequestEntityTooLarge, "request too large")
		return
	}
	var req BitLockerKeyEscrowRequest
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		diagErrorResponse(w, http.StatusBadRequest, "invalid request")
		return
	}
	if !bitlockerMountRE.MatchString(req.Mount) || !bitlockerKeyIDRE.MatchString(req.KeyID) || !bitlockerPasswordRE.MatchString(req.RecoveryPassword) {
		diagErrorResponse(w, http.StatusBadRequest, "invalid request")
		return
	}

	h.mu.Lock()
	if h.bitlockerRateLimiter == nil {
		h.bitlockerRateLimiter = newDiagBundleRateLimiter(20, time.Hour)
	}
	limiter := h.bitlockerRateLimiter
	h.mu.Unlock()
	if !limiter.allow(c.id.DeviceID) {
		diagErrorResponse(w, http.StatusTooManyRequests, "rate limit exceeded")
		return
	}

	if err := h.OnBitLockerKeyEscrow(r.Context(), c.id.TenantID, c.id.DeviceID, req.Mount, req.KeyID, req.RecoveryPassword); err != nil {
		diagErrorResponse(w, http.StatusInternalServerError, "could not store key")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]string{"ok": "true"})
}
