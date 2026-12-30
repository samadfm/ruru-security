// SPDX-License-Identifier: AGPL-3.0-only
package main

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/ruru-security/ruru/internal/agent/report"
	"github.com/ruru-security/ruru/internal/agent/state"
	"github.com/ruru-security/ruru/internal/ipc"
	"github.com/ruru-security/ruru/internal/signedcmd"
)

const (
	ownerKeyAuditFileName  = "owner-key-audit.jsonl"
	ownerKeyApproveTimeout = 10 * time.Second
	maxPinnedOwnerRoots    = 16
)

type ownerKeyApprovalClient interface {
	CheckOwnerKeyApproval(ctx context.Context) (report.OwnerKeyApprovalStatus, error)
	ApproveOwnerKey(ctx context.Context, requestID string) ([]signedcmd.RootAuthenticator, error)
}

// ownerKeyTrustClient is implemented by the real server client: it also returns
// the installation ID and console origins that signed commands are checked against.
type ownerKeyTrustClient interface {
	ApproveOwnerKeyTrust(ctx context.Context, requestID string) (report.OwnerKeyTrust, error)
}

type ownerKeyAuditEvent struct {
	At        string `json:"at"`
	Action    string `json:"action"`
	DeviceID  string `json:"device_id"`
	RequestID string `json:"request_id"`
	RootCount int    `json:"root_count"`
}

// ownerKeyApprover coordinates one-time owner passkey root pinning via the
// local tray Approve button. It refuses to replace existing pinned roots.
type ownerKeyApprover struct {
	mu      sync.Mutex
	id      *state.Identity
	dataDir string
	client  ownerKeyApprovalClient
	cache   *statusCache
	nowFn   func() time.Time
	pending *ipc.OwnerKeyApprovalPending
}

func newOwnerKeyApprover(id *state.Identity, dataDir string, client ownerKeyApprovalClient, cache *statusCache, nowFn func() time.Time) *ownerKeyApprover {
	if nowFn == nil {
		nowFn = time.Now
	}
	return &ownerKeyApprover{
		id:      id,
		dataDir: dataDir,
		client:  client,
		cache:   cache,
		nowFn:   nowFn,
	}
}

func (a *ownerKeyApprover) now() time.Time {
	if a != nil && a.nowFn != nil {
		return a.nowFn().UTC()
	}
	return time.Now().UTC()
}

// PollPending asks the server over mTLS whether an owner-confirmed approval
// request is waiting, ONLY when the agent currently has zero pinned roots.
func (a *ownerKeyApprover) PollPending(ctx context.Context) error {
	if a == nil || a.id == nil || a.client == nil {
		return nil
	}
	a.mu.Lock()
	hasRoots := a.trustComplete()
	a.mu.Unlock()
	if hasRoots {
		a.mu.Lock()
		a.pending = nil
		a.mu.Unlock()
		if a.cache != nil {
			a.cache.SetOwnerKeyApproval(nil)
		}
		return nil
	}

	st, err := a.client.CheckOwnerKeyApproval(ctx)
	if err != nil {
		return err
	}
	var next *ipc.OwnerKeyApprovalPending
	if st.Pending && ipc.IsUUID(strings.TrimSpace(st.RequestID)) {
		next = &ipc.OwnerKeyApprovalPending{
			RequestID: strings.TrimSpace(st.RequestID),
			ExpiresAt: strings.TrimSpace(st.ExpiresAt),
		}
	}
	a.mu.Lock()
	if a.trustComplete() {
		next = nil
	}
	a.pending = next
	a.mu.Unlock()
	if a.cache != nil {
		a.cache.SetOwnerKeyApproval(next)
	}
	// The owner already confirmed with a passkey in the console, so the agent
	// completes the approval itself. No click on this computer is needed.
	if next != nil {
		if _, ipcErr := a.ApproveOwnerKey(next.RequestID); ipcErr != nil {
			return errors.New(ipcErr.Message)
		}
	}
	return nil
}

// ApproveOwnerKey handles the tray Approve click. It refuses if roots are
// already pinned, fetches the roots from the server over mTLS for the matching
// request ID, validates and pins them once, and writes a local audit event.
func (a *ownerKeyApprover) ApproveOwnerKey(requestID string) (ipc.OwnerKeyAck, *ipc.Error) {
	if a == nil || a.id == nil || a.client == nil {
		return ipc.OwnerKeyAck{}, &ipc.Error{Code: ipc.ErrInternal, Message: "owner key approval is not configured"}
	}
	reqID := strings.TrimSpace(requestID)
	if !ipc.IsUUID(reqID) {
		return ipc.OwnerKeyAck{}, &ipc.Error{Code: ipc.ErrBadRequest, Message: "invalid request_id"}
	}

	a.mu.Lock()
	if a.trustComplete() {
		a.pending = nil
		a.mu.Unlock()
		if a.cache != nil {
			a.cache.SetOwnerKeyApproval(nil)
		}
		return ipc.OwnerKeyAck{}, &ipc.Error{Code: ipc.ErrAccess, Message: "owner key is already pinned on this computer"}
	}
	if a.pending == nil || subtle.ConstantTimeCompare([]byte(a.pending.RequestID), []byte(reqID)) != 1 {
		a.mu.Unlock()
		return ipc.OwnerKeyAck{}, &ipc.Error{Code: ipc.ErrNotFound, Message: "no matching owner key approval request"}
	}
	a.mu.Unlock()

	ctx, cancel := context.WithTimeout(context.Background(), ownerKeyApproveTimeout)
	defer cancel()
	var trust report.OwnerKeyTrust
	var roots []signedcmd.RootAuthenticator
	var err error
	if tc, ok := a.client.(ownerKeyTrustClient); ok {
		trust, err = tc.ApproveOwnerKeyTrust(ctx, reqID)
		roots = trust.RootAuthenticators
	} else {
		roots, err = a.client.ApproveOwnerKey(ctx, reqID)
	}
	if err != nil {
		return ipc.OwnerKeyAck{}, &ipc.Error{Code: ipc.ErrInternal, Message: "could not complete owner key approval"}
	}
	cleanRoots, err := validateOwnerRoots(roots)
	if err != nil {
		return ipc.OwnerKeyAck{}, &ipc.Error{Code: ipc.ErrBadRequest, Message: err.Error()}
	}

	now := a.now()
	a.mu.Lock()
	defer a.mu.Unlock()
	// Re-check under lock so existing roots can never be overwritten.
	if a.trustComplete() {
		a.pending = nil
		if a.cache != nil {
			a.cache.SetOwnerKeyApproval(nil)
		}
		return ipc.OwnerKeyAck{}, &ipc.Error{Code: ipc.ErrAccess, Message: "owner key is already pinned on this computer"}
	}
	prevRoots := a.id.RootAuthenticators
	prevInstall := a.id.InstallationID
	prevOrigins := a.id.AllowedOrigins
	if len(prevRoots) > 0 {
		// Repair of an older enrollment: the owner roots are already pinned. They
		// must be exactly the roots the server releases now, and only the missing
		// installation ID and origins are filled in. Pinned roots never change.
		if !sameOwnerRoots(prevRoots, cleanRoots) {
			return ipc.OwnerKeyAck{}, &ipc.Error{Code: ipc.ErrAccess, Message: "owner keys do not match the keys already pinned on this computer"}
		}
	} else {
		a.id.RootAuthenticators = cleanRoots
	}
	// An older server sends no installation ID: pin the roots only, as before.
	if trust.InstallationID != "" && a.id.InstallationID == "" {
		if !ipc.IsUUID(strings.TrimSpace(trust.InstallationID)) {
			a.id.RootAuthenticators = prevRoots
			return ipc.OwnerKeyAck{}, &ipc.Error{Code: ipc.ErrBadRequest, Message: "the server did not send a valid installation ID"}
		}
		a.id.InstallationID = strings.ToLower(strings.TrimSpace(trust.InstallationID))
	}
	if trust.InstallationID != "" && len(a.id.AllowedOrigins) == 0 {
		origins, oerr := cleanOwnerOrigins(trust.AllowedOrigins)
		if oerr != nil {
			a.id.RootAuthenticators = prevRoots
			a.id.InstallationID = prevInstall
			return ipc.OwnerKeyAck{}, &ipc.Error{Code: ipc.ErrBadRequest, Message: oerr.Error()}
		}
		a.id.AllowedOrigins = origins
	}
	if a.dataDir != "" {
		if err := state.Save(a.dataDir, a.id, now); err != nil {
			a.id.RootAuthenticators = prevRoots
			a.id.InstallationID = prevInstall
			a.id.AllowedOrigins = prevOrigins
			return ipc.OwnerKeyAck{}, &ipc.Error{Code: ipc.ErrInternal, Message: "could not save pinned owner key"}
		}
		if err := writeOwnerKeyAuditEvent(a.dataDir, ownerKeyAuditEvent{
			At:        now.Format(time.RFC3339),
			Action:    "owner_key.pinned",
			DeviceID:  a.id.DeviceID,
			RequestID: reqID,
			RootCount: len(cleanRoots),
		}); err != nil {
			// Pinning already succeeded; best-effort audit write should not drop pinned state.
			_ = err
		}
	}
	a.pending = nil
	if a.cache != nil {
		a.cache.SetOwnerKeyApproval(nil)
	}
	return ipc.OwnerKeyAck{
		Approved: true,
		Message:  "Owner key approved for this computer.",
	}, nil
}

func validateOwnerRoots(roots []signedcmd.RootAuthenticator) ([]signedcmd.RootAuthenticator, error) {
	if len(roots) == 0 || len(roots) > maxPinnedOwnerRoots {
		return nil, fmt.Errorf("expected 1 to %d owner root authenticators", maxPinnedOwnerRoots)
	}
	seen := make(map[string]bool, len(roots))
	out := make([]signedcmd.RootAuthenticator, 0, len(roots))
	for _, r := range roots {
		r.KeyID = strings.TrimSpace(r.KeyID)
		r.AdminID = strings.TrimSpace(r.AdminID)
		r.PublicKeySPKI = strings.TrimSpace(r.PublicKeySPKI)
		if r.KeyID == "" || r.AdminID == "" || r.PublicKeySPKI == "" {
			return nil, errors.New("root authenticator is missing required fields")
		}
		if seen[r.KeyID] {
			return nil, errors.New("duplicate root authenticator key_id")
		}
		seen[r.KeyID] = true
		_, alg, err := signedcmd.ParseSPKIPublicKey(r.PublicKeySPKI)
		if err != nil {
			return nil, fmt.Errorf("invalid root authenticator public key: %w", err)
		}
		r.Algorithm = alg
		out = append(out, r)
	}
	return out, nil
}

func writeOwnerKeyAuditEvent(dataDir string, ev ownerKeyAuditEvent) error {
	line, err := json.Marshal(ev)
	if err != nil {
		return err
	}
	line = append(line, '\n')
	root, err := os.OpenRoot(filepath.Clean(dataDir))
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	f, err := root.OpenFile(ownerKeyAuditFileName, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	if _, err := f.Write(line); err != nil {
		return err
	}
	return f.Sync()
}

// ownerKeyActionProxy delegates IPC owner_key.approve calls to the active
// AgentSyncRunner once enrollment/sync startup completes.
type ownerKeyActionProxy struct {
	mu     sync.RWMutex
	target ipc.OwnerKeyActions
}

func (p *ownerKeyActionProxy) Set(target ipc.OwnerKeyActions) {
	p.mu.Lock()
	p.target = target
	p.mu.Unlock()
}

func (p *ownerKeyActionProxy) ApproveOwnerKey(requestID string) (ipc.OwnerKeyAck, *ipc.Error) {
	p.mu.RLock()
	t := p.target
	p.mu.RUnlock()
	if t == nil {
		return ipc.OwnerKeyAck{}, &ipc.Error{Code: ipc.ErrNotFound, Message: "agent is not enrolled yet"}
	}
	return t.ApproveOwnerKey(requestID)
}
