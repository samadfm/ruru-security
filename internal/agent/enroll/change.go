// SPDX-License-Identifier: AGPL-3.0-only

package enroll

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/ruru-security/ruru/internal/approval"
)

// MaxChangeBytes bounds an address change file.
const MaxChangeBytes = 8 << 10

// Errors for address changes.
var (
	ErrChange         = errors.New("enroll: invalid address change")
	ErrChangeRollback = errors.New("enroll: address change is not newer than the one held")
	ErrChangeDevice   = errors.New("enroll: address change is for another device or tenant")
)

// AddressChange moves an agent to new Server addresses when it can no longer
// reach the old ones. The Owner creates it in the console; the Client root
// credential (the Owner's security key) approves the exact file bytes. A
// local administrator applies it; the agent accepts it only if the approval
// verifies against the root key pinned at enrollment. The Server alone can
// not produce one.
type AddressChange struct {
	TenantID string
	DeviceID string // empty means every device of the tenant
	Version  uint64
	Servers  []Server
	IssuedAt time.Time
	Expires  time.Time
}

type changeJSON struct {
	TenantID  string    `json:"tenant_id"`
	DeviceID  string    `json:"device_id"`
	Version   uint64    `json:"version"`
	Servers   []string  `json:"servers"`
	IssuedAt  time.Time `json:"issued_at"`
	ExpiresAt time.Time `json:"expires_at"`
}

// ChangeFile is the file a technician copies to the device.
type ChangeFile struct {
	Change   json.RawMessage    `json:"change"`
	Approval approval.Assertion `json:"approval"`
}

// VerifyAddressChange checks the root approval over the exact change bytes,
// then the content. heldVersion is the last applied change version.
func VerifyAddressChange(file []byte, root approval.Key, rp approval.RelyingParty,
	tenantID, deviceID string, heldVersion uint64, now time.Time) (*AddressChange, error) {
	if len(file) == 0 || len(file) > MaxChangeBytes {
		return nil, ErrChange
	}
	var f ChangeFile
	dec := json.NewDecoder(bytes.NewReader(file))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&f); err != nil || dec.More() || len(f.Change) == 0 {
		return nil, ErrChange
	}
	if _, err := approval.Verify(f.Approval, root, approval.AddressChangeChallenge(f.Change), rp); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrChange, err)
	}
	var j changeJSON
	cd := json.NewDecoder(bytes.NewReader(f.Change))
	cd.DisallowUnknownFields()
	if err := cd.Decode(&j); err != nil || cd.More() {
		return nil, ErrChange
	}
	if j.TenantID != tenantID || (j.DeviceID != "" && j.DeviceID != deviceID) {
		return nil, ErrChangeDevice
	}
	if j.Version <= heldVersion {
		return nil, ErrChangeRollback
	}
	if j.IssuedAt.IsZero() || j.ExpiresAt.IsZero() || !j.IssuedAt.Before(j.ExpiresAt) ||
		j.ExpiresAt.Sub(j.IssuedAt) > 30*24*time.Hour || !now.Before(j.ExpiresAt) {
		return nil, fmt.Errorf("%w: validity window", ErrChange)
	}
	servers, err := ParseServers(j.Servers)
	if err != nil {
		return nil, err
	}
	return &AddressChange{TenantID: j.TenantID, DeviceID: j.DeviceID, Version: j.Version,
		Servers: servers, IssuedAt: j.IssuedAt, Expires: j.ExpiresAt}, nil
}
