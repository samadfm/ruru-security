// SPDX-License-Identifier: AGPL-3.0-only
package agentapi

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"time"
)

const maxOwnerKeyApproveBodyBytes = 4 << 10

type ownerKeyApprovalCheckResponse struct {
	Pending   bool   `json:"pending"`
	RequestID string `json:"request_id,omitempty"`
	ExpiresAt string `json:"expires_at,omitempty"`
}

type ownerKeyApproveRequest struct {
	RequestID string `json:"request_id"`
}

// ownerKeyApprovalCheck returns whether the owner has confirmed a pending
// owner-key approval for this mTLS-authenticated device. No keys are returned
// on this endpoint; keys are released only after tray Approve.
func (h *Handler) ownerKeyApprovalCheck(w http.ResponseWriter, r *http.Request) {
	c, ok := h.authenticate(w, r)
	if !ok {
		return
	}
	if c.status == "pending" {
		http.Error(w, `{"error":"device pending approval"}`, http.StatusForbidden)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	if h.CheckOwnerKeyApproval != nil {
		if reqID, exp, pending := h.CheckOwnerKeyApproval(r.Context(), c.id.TenantID, c.id.DeviceID, h.now()); pending {
			_ = json.NewEncoder(w).Encode(ownerKeyApprovalCheckResponse{
				Pending:   true,
				RequestID: reqID,
				ExpiresAt: exp.UTC().Format(time.RFC3339),
			})
			return
		}
	}
	_ = json.NewEncoder(w).Encode(ownerKeyApprovalCheckResponse{Pending: false})
}

// ownerKeyApprovalApprove is called by the agent over mTLS only after the user
// clicks Approve in the tray. Only when both owner passkey confirmation and
// tray Approve match this device and request_id does the server release the
// owner root authenticators once.
func (h *Handler) ownerKeyApprovalApprove(w http.ResponseWriter, r *http.Request) {
	c, ok := h.authenticate(w, r)
	if !ok {
		return
	}
	if c.status == "pending" {
		http.Error(w, `{"error":"device pending approval"}`, http.StatusForbidden)
		return
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, maxOwnerKeyApproveBodyBytes+1))
	if err != nil || len(raw) > maxOwnerKeyApproveBodyBytes {
		http.Error(w, `{"error":"invalid request body"}`, http.StatusBadRequest)
		return
	}
	var req ownerKeyApproveRequest
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		http.Error(w, `{"error":"invalid json"}`, http.StatusBadRequest)
		return
	}
	req.RequestID = strings.TrimSpace(req.RequestID)
	if len(req.RequestID) != 36 {
		http.Error(w, `{"error":"invalid request_id"}`, http.StatusBadRequest)
		return
	}
	if h.ApproveOwnerKeyRelease == nil {
		http.Error(w, `{"error":"owner key approval not enabled"}`, http.StatusNotFound)
		return
	}
	roots, err := h.ApproveOwnerKeyRelease(r.Context(), c.id.TenantID, c.id.DeviceID, req.RequestID, h.now())
	if err != nil || len(roots) == 0 {
		http.Error(w, `{"error":"no matching owner key approval"}`, http.StatusNotFound)
		return
	}
	out := map[string]any{
		"root_authenticators": roots,
	}
	if h.OwnerKeyTrust != nil {
		if instID, origins := h.OwnerKeyTrust(); instID != "" {
			out["installation_id"] = instID
			out["allowed_origins"] = origins
		}
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(out)
}
