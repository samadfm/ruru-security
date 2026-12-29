// SPDX-License-Identifier: AGPL-3.0-only
package agentapi

import (
	"encoding/json"
	"net/http"
	"strings"

	"github.com/google/uuid"
)

// remoteSessionWS authenticates the endpoint agent over mTLS and connects it to
// the server's binary WebSocket relay for sessionID. Only active (non-revoked,
// non-pending) devices matching the session's tenant and device ID may join.
func (h *Handler) remoteSessionWS(w http.ResponseWriter, r *http.Request) {
	c, ok := h.authenticate(w, r)
	if !ok {
		return
	}
	if c.status != "active" {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusForbidden)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "device is not active"})
		return
	}
	sessionID := strings.TrimSpace(r.PathValue("sessionID"))
	if _, err := uuid.Parse(sessionID); err != nil {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "invalid sessionID"})
		return
	}
	if h.RemoteRelay == nil {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusServiceUnavailable)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "remote relay not available"})
		return
	}
	h.RemoteRelay.ServeAgent(w, r, c.id.TenantID, c.id.DeviceID, sessionID)
}
