// SPDX-License-Identifier: AGPL-3.0-only
package signedcmd

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/ruru-security/ruru/internal/release"
)

// Replay store and clock/CRL constants (B-017 R2.7, R2.9, note 1).
const (
	ExecutedLogFileName = "executed-commands.log"
	CommandStateFile    = "command-state.json"
	MaxReplayFileBytes  = 1 << 20   // 1 MiB hard cap
	PruneThresholdBytes = 256 << 10 // compact when log exceeds 256 KiB
	MaxClockSkew        = 5 * time.Minute
	MaxCRLAge           = 7 * 24 * time.Hour
	ReplayRetentionPad  = 24 * time.Hour // keep entries past longest policy expiry
)

type executedEntry struct {
	CommandID string `json:"command_id"`
	ExpiresAt string `json:"expires_at"`
}

// PersistentState holds the agent's monotonic clock, credential signCounts,
// cached signed revocation list metadata, and software manifest verifier state.
type PersistentState struct {
	LastTrustedUTC           time.Time                              `json:"last_trusted_utc"`
	SignCounts               map[string]uint32                      `json:"sign_counts,omitempty"`
	CRLVersion               uint64                                 `json:"crl_version"`
	CRLFetchedAt             time.Time                              `json:"crl_fetched_at"`
	RevokedKeyIDs            []string                               `json:"revoked_key_ids,omitempty"`
	RevokedDelegationIDs     []string                               `json:"revoked_delegation_ids,omitempty"`
	SoftwareManifestVerifier *release.SoftwareManifestVerifierState `json:"software_manifest_verifier,omitempty"`
}

// RevocationList is signed by a pinned root authenticator (B-017 R2.9).
type RevocationList struct {
	V                    int        `json:"v"`
	InstallationID       string     `json:"installation_id"`
	CRLVersion           uint64     `json:"crl_version"`
	IssuedAt             string     `json:"issued_at"`
	RevokedKeyIDs        []string   `json:"revoked_key_ids,omitempty"`
	RevokedDelegationIDs []string   `json:"revoked_delegation_ids,omitempty"`
	RootSignature        *Signature `json:"root_signature,omitempty"`
}

type unsignedCRL struct {
	V                    int      `json:"v"`
	InstallationID       string   `json:"installation_id"`
	CRLVersion           uint64   `json:"crl_version"`
	IssuedAt             string   `json:"issued_at"`
	RevokedKeyIDs        []string `json:"revoked_key_ids,omitempty"`
	RevokedDelegationIDs []string `json:"revoked_delegation_ids,omitempty"`
}

// SigningChallenge returns SHA-256(JCS(crl without root_signature)).
func (c RevocationList) SigningChallenge() ([32]byte, error) {
	jcs, err := CanonicalizeValue(unsignedCRL{
		V:                    c.V,
		InstallationID:       c.InstallationID,
		CRLVersion:           c.CRLVersion,
		IssuedAt:             c.IssuedAt,
		RevokedKeyIDs:        c.RevokedKeyIDs,
		RevokedDelegationIDs: c.RevokedDelegationIDs,
	})
	if err != nil {
		return [32]byte{}, err
	}
	return sha256.Sum256(jcs), nil
}

// VerifyRevocationList validates a root-signed CRL against the agent's pinned roots.
func VerifyRevocationList(crl RevocationList, trust TrustStore, prevCRLVersion uint64, prevRootSignCount uint32) (uint32, error) {
	if crl.V != 1 {
		return 0, fmt.Errorf("crl: unsupported version %d", crl.V)
	}
	if !strings.EqualFold(crl.InstallationID, trust.InstallationID) {
		return 0, errors.New("crl: installation_id mismatch")
	}
	if crl.CRLVersion < prevCRLVersion {
		return 0, fmt.Errorf("crl: rollback version %d < %d", crl.CRLVersion, prevCRLVersion)
	}
	if _, err := time.Parse(time.RFC3339, crl.IssuedAt); err != nil {
		return 0, fmt.Errorf("crl: invalid issued_at: %w", err)
	}
	if crl.RootSignature == nil {
		return 0, errors.New("crl: missing root_signature")
	}
	_, rootPub, ok := trust.FindRoot(crl.RootSignature.KeyID)
	if !ok {
		return 0, errors.New("crl: root_signature key is not a pinned root authenticator")
	}
	ch, err := crl.SigningChallenge()
	if err != nil {
		return 0, err
	}
	return VerifyWebAuthnAssertion(*crl.RootSignature, rootPub, ch, trust.WebAuthn, prevRootSignCount)
}

// CheckClockWindow enforces B-017 R2.7:
//   - localUTC >= lastTrustedUTC - 5m (prevents clock rollback from reviving expired commands)
//   - localUTC >= notBefore - 5m
//   - localUTC <= expiresAt + 5m
func CheckClockWindow(localUTC, lastTrustedUTC, notBefore, expiresAt time.Time) error {
	localUTC = localUTC.UTC()
	if !lastTrustedUTC.IsZero() && localUTC.Before(lastTrustedUTC.UTC().Add(-MaxClockSkew)) {
		return errors.New("clock: local clock rolled back behind last_trusted_utc")
	}
	if localUTC.Before(notBefore.UTC().Add(-MaxClockSkew)) {
		return errors.New("clock: command not yet valid (before not_before)")
	}
	if localUTC.After(expiresAt.UTC().Add(MaxClockSkew)) {
		return errors.New("clock: command expired")
	}
	return nil
}

// CheckCRLFreshness enforces B-017 R2.9: if the cached revocation list is older
// than 7 days (or has never been fetched), remote commands are refused.
func CheckCRLFreshness(crlFetchedAt, now time.Time) error {
	if crlFetchedAt.IsZero() {
		return errors.New("crl: revocation list has not been fetched")
	}
	if now.UTC().Sub(crlFetchedAt.UTC()) > MaxCRLAge {
		return errors.New("crl: cached revocation list is older than 7 days")
	}
	return nil
}

// StateStore manages the append-only executed command_id log (0600, size-capped,
// pruned past longest command expiry) and command-state.json inside the agent
// data directory without SQLite or external dependencies.
type StateStore struct {
	dir      string
	mu       sync.Mutex
	executed map[string]time.Time // command_id (lowercase) -> expires_at
	logSize  int64
	state    PersistentState
}

// OpenStateStore loads the executed command log and persistent state from dir.
func OpenStateStore(dir string) (*StateStore, error) {
	s := &StateStore{
		dir:      dir,
		executed: make(map[string]time.Time),
		state: PersistentState{
			SignCounts: make(map[string]uint32),
		},
	}
	if err := s.load(); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *StateStore) load() error {
	root, err := os.OpenRoot(s.dir)
	if err != nil {
		return err
	}
	defer root.Close()

	// Load append-only executed-commands.log if present.
	if f, err := root.Open(ExecutedLogFileName); err == nil {
		defer f.Close()
		if fi, serr := f.Stat(); serr == nil {
			s.logSize = fi.Size()
		}
		sc := bufio.NewScanner(io.LimitReader(f, MaxReplayFileBytes))
		for sc.Scan() {
			line := bytes.TrimSpace(sc.Bytes())
			if len(line) == 0 {
				continue
			}
			var ent executedEntry
			if err := json.Unmarshal(line, &ent); err != nil || ent.CommandID == "" {
				continue
			}
			exp, err := time.Parse(time.RFC3339, ent.ExpiresAt)
			if err != nil {
				continue
			}
			s.executed[strings.ToLower(ent.CommandID)] = exp.UTC()
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}

	// Load command-state.json if present.
	if f, err := root.Open(CommandStateFile); err == nil {
		defer f.Close()
		raw, rerr := io.ReadAll(io.LimitReader(f, 256<<10))
		if rerr != nil {
			return rerr
		}
		if len(bytes.TrimSpace(raw)) > 0 {
			var st PersistentState
			if err := json.Unmarshal(raw, &st); err != nil {
				return fmt.Errorf("state: decode %s: %w", CommandStateFile, err)
			}
			if st.SignCounts == nil {
				st.SignCounts = make(map[string]uint32)
			}
			s.state = st
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

// HasExecuted reports whether commandID has already been recorded.
func (s *StateStore) HasExecuted(commandID string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, ok := s.executed[strings.ToLower(strings.TrimSpace(commandID))]
	return ok
}

// RecordExecuted appends commandID to the 0600 executed-commands.log file and
// compacts/prunes entries past expiry when the log exceeds PruneThresholdBytes.
func (s *StateStore) RecordExecuted(commandID string, expiresAt, now time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	cid := strings.ToLower(strings.TrimSpace(commandID))
	if cid == "" {
		return errors.New("replay: empty command_id")
	}
	if _, exists := s.executed[cid]; exists {
		return errors.New("replay: command_id already executed")
	}
	line, err := json.Marshal(executedEntry{
		CommandID: cid,
		ExpiresAt: expiresAt.UTC().Format(time.RFC3339),
	})
	if err != nil {
		return err
	}
	line = append(line, '\n')

	if s.logSize+int64(len(line)) > PruneThresholdBytes {
		s.executed[cid] = expiresAt.UTC()
		return s.compactLocked(now)
	}

	root, err := os.OpenRoot(s.dir)
	if err != nil {
		return err
	}
	defer root.Close()
	f, err := root.OpenFile(ExecutedLogFileName, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(line); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	s.executed[cid] = expiresAt.UTC()
	s.logSize += int64(len(line))
	return nil
}

// Prune removes executed command IDs whose expires_at + ReplayRetentionPad is
// in the past and rewrites executed-commands.log atomically (0600).
func (s *StateStore) Prune(now time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.compactLocked(now)
}

func (s *StateStore) compactLocked(now time.Time) error {
	cutoff := now.UTC().Add(-ReplayRetentionPad)
	var buf bytes.Buffer
	kept := make(map[string]time.Time, len(s.executed))
	for cid, exp := range s.executed {
		if exp.After(cutoff) {
			b, err := json.Marshal(executedEntry{
				CommandID: cid,
				ExpiresAt: exp.UTC().Format(time.RFC3339),
			})
			if err != nil {
				return err
			}
			if int64(buf.Len()+len(b)+1) > MaxReplayFileBytes {
				break
			}
			buf.Write(b)
			buf.WriteByte('\n')
			kept[cid] = exp
		}
	}
	if err := atomicWriteRootFile(s.dir, ExecutedLogFileName, buf.Bytes()); err != nil {
		return err
	}
	s.executed = kept
	s.logSize = int64(buf.Len())
	return nil
}

// Snapshot returns a copy of the current PersistentState.
func (s *StateStore) Snapshot() PersistentState {
	s.mu.Lock()
	defer s.mu.Unlock()
	cp := s.state
	cp.SignCounts = make(map[string]uint32, len(s.state.SignCounts))
	for k, v := range s.state.SignCounts {
		cp.SignCounts[k] = v
	}
	cp.RevokedKeyIDs = append([]string(nil), s.state.RevokedKeyIDs...)
	cp.RevokedDelegationIDs = append([]string(nil), s.state.RevokedDelegationIDs...)
	if s.state.SoftwareManifestVerifier != nil {
		cp.SoftwareManifestVerifier = new(release.SoftwareManifestVerifierState)
		*cp.SoftwareManifestVerifier = s.state.SoftwareManifestVerifier.Clone()
	}
	return cp
}

// SoftwareManifestVerifierState returns a copy of the current software manifest verifier state.
func (s *StateStore) SoftwareManifestVerifierState() release.SoftwareManifestVerifierState {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.state.SoftwareManifestVerifier == nil {
		return release.SoftwareManifestVerifierState{
			MaxCounterByKey: make(map[string]uint64),
			RetiredKeys:     make(map[string]bool),
		}
	}
	return s.state.SoftwareManifestVerifier.Clone()
}

// UpdateSoftwareManifestVerifierState persists an updated software manifest verifier state.
func (s *StateStore) UpdateSoftwareManifestVerifierState(state release.SoftwareManifestVerifierState) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	cloned := state.Clone()
	s.state.SoftwareManifestVerifier = &cloned
	return s.saveStateLocked()
}

// UpdateLastTrustedUTC advances last_trusted_utc monotonically (never rolls back).
func (s *StateStore) UpdateLastTrustedUTC(serverUTC time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	u := serverUTC.UTC()
	if u.After(s.state.LastTrustedUTC) {
		s.state.LastTrustedUTC = u
		return s.saveStateLocked()
	}
	return nil
}

// UpdateSignCount persists a higher signCount for keyID.
func (s *StateStore) UpdateSignCount(keyID string, count uint32) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if count > s.state.SignCounts[keyID] {
		s.state.SignCounts[keyID] = count
		return s.saveStateLocked()
	}
	return nil
}

// UpdateCRL persists a verified revocation list snapshot and fetch timestamp.
func (s *StateStore) UpdateCRL(version uint64, revokedKeys, revokedDelegations []string, fetchedAt time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if version < s.state.CRLVersion {
		return fmt.Errorf("crl: cannot roll back version %d < %d", version, s.state.CRLVersion)
	}
	s.state.CRLVersion = version
	s.state.CRLFetchedAt = fetchedAt.UTC()
	s.state.RevokedKeyIDs = append([]string(nil), revokedKeys...)
	s.state.RevokedDelegationIDs = append([]string(nil), revokedDelegations...)
	return s.saveStateLocked()
}

// IsRevoked reports whether keyID or delegationID is in the cached revocation list.
func (s *StateStore) IsRevoked(keyID, delegationID string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, k := range s.state.RevokedKeyIDs {
		if k == keyID {
			return true
		}
	}
	if delegationID != "" {
		for _, d := range s.state.RevokedDelegationIDs {
			if strings.EqualFold(d, delegationID) {
				return true
			}
		}
	}
	return false
}

func (s *StateStore) saveStateLocked() error {
	raw, err := json.MarshalIndent(s.state, "", "  ")
	if err != nil {
		return err
	}
	return atomicWriteRootFile(s.dir, CommandStateFile, raw)
}

func atomicWriteRootFile(dir, name string, data []byte) error {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer root.Close()
	tmp := name + ".tmp"
	f, err := root.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return root.Rename(tmp, name)
}
