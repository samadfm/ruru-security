// SPDX-License-Identifier: AGPL-3.0-only
package api

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/ruru-security/ruru/internal/release"
	"github.com/ruru-security/ruru/internal/server/auth"
)

// RolloutMode values for per-Client automatic update policy (B-047 section 4).
const (
	RolloutModeAutomatic = "automatic"
	RolloutModePinned    = "pinned"
	RolloutModePaused    = "paused"
)

// AgentRelease is one offline-signed release bundle verified and stored by the server.
type AgentRelease struct {
	ID             string             `json:"id"`
	KeyID          string             `json:"key_id"`
	ReleaseCounter uint64             `json:"release_counter"`
	Version        string             `json:"version"`
	CreatedAt      time.Time          `json:"created_at"`
	ExpiresAt      time.Time          `json:"expires_at"`
	RetireKeyID    string             `json:"retire_key_id,omitempty"`
	BundleSHA256   string             `json:"bundle_sha256"`
	Paused         bool               `json:"paused"`
	UploadedAt     time.Time          `json:"uploaded_at"`
	Artifacts      []release.Artifact `json:"artifacts,omitempty"`
	ExpiryWarning  bool               `json:"expiry_warning"`
	StoragePath    string             `json:"-"`
}

// ClientRolloutPolicy is a Client's automatic update rollout setting.
type ClientRolloutPolicy struct {
	ClientID        string    `json:"client_id"`
	Mode            string    `json:"mode"`
	PinnedReleaseID string    `json:"pinned_release_id,omitempty"`
	UpdatedAt       time.Time `json:"updated_at,omitempty"`
}

// --- MemStore implementation ---

func (m *MemStore) SaveAgentRelease(_ context.Context, rec AgentRelease, manifestJSON, manifestSig []byte, storagePath string, _ string) (AgentRelease, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.releasesByID == nil {
		m.releasesByID = make(map[string]AgentRelease)
	}
	for _, existing := range m.releasesByID {
		if existing.KeyID == rec.KeyID && existing.ReleaseCounter == rec.ReleaseCounter {
			return AgentRelease{}, fmt.Errorf("release (%s, %d) already exists", rec.KeyID, rec.ReleaseCounter)
		}
	}
	if rec.ID == "" {
		id, err := newUUIDv4()
		if err != nil {
			return AgentRelease{}, err
		}
		rec.ID = id
	}
	if rec.UploadedAt.IsZero() {
		rec.UploadedAt = time.Now().UTC()
	}
	_ = manifestJSON
	_ = manifestSig
	rec.StoragePath = storagePath
	m.releasesByID[rec.ID] = rec
	return rec, nil
}

func (m *MemStore) GetAgentRelease(_ context.Context, releaseID string) (AgentRelease, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	r, ok := m.releasesByID[releaseID]
	if !ok {
		return AgentRelease{}, ErrNotFound
	}
	return r, nil
}

func (m *MemStore) ListAgentReleases(_ context.Context) ([]AgentRelease, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	now := time.Now().UTC()
	out := make([]AgentRelease, 0, len(m.releasesByID))
	for _, r := range m.releasesByID {
		cp := r
		cp.ExpiryWarning = cp.ExpiresAt.Sub(now) <= release.ExpiryWarningWindow
		out = append(out, cp)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].UploadedAt.After(out[j].UploadedAt)
	})
	return out, nil
}

func (m *MemStore) GetReleaseVerifierState(_ context.Context) (release.VerifierState, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	st := release.VerifierState{
		MaxCounterByKey: make(map[string]uint64),
		RetiredKeys:     make(map[string]bool),
	}
	for _, r := range m.releasesByID {
		if r.ReleaseCounter > st.MaxCounterByKey[r.KeyID] {
			st.MaxCounterByKey[r.KeyID] = r.ReleaseCounter
		}
		if r.RetireKeyID != "" {
			st.RetiredKeys[r.RetireKeyID] = true
		}
		if r.CreatedAt.After(st.NewestCreatedAt) {
			st.NewestCreatedAt = r.CreatedAt.UTC()
		}
	}
	return st, nil
}

func (m *MemStore) GetClientRolloutPolicy(_ context.Context, clientID string) (ClientRolloutPolicy, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if _, ok := m.clients[clientID]; !ok {
		return ClientRolloutPolicy{}, ErrNotFound
	}
	if p, ok := m.rolloutPolicies[clientID]; ok {
		return p, nil
	}
	return ClientRolloutPolicy{ClientID: clientID, Mode: RolloutModeAutomatic}, nil
}

func (m *MemStore) SaveClientRolloutPolicy(_ context.Context, p ClientRolloutPolicy, _ string) (ClientRolloutPolicy, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.clients[p.ClientID]; !ok {
		return ClientRolloutPolicy{}, ErrNotFound
	}
	if p.Mode == RolloutModePinned {
		if _, ok := m.releasesByID[p.PinnedReleaseID]; !ok {
			return ClientRolloutPolicy{}, ErrNotFound
		}
	}
	if m.rolloutPolicies == nil {
		m.rolloutPolicies = make(map[string]ClientRolloutPolicy)
	}
	p.UpdatedAt = time.Now().UTC()
	m.rolloutPolicies[p.ClientID] = p
	return p, nil
}

// --- PgStore implementation ---

func (s *PgStore) SaveAgentRelease(ctx context.Context, rec AgentRelease, manifestJSON, manifestSig []byte, storagePath string, uploadedBy string) (AgentRelease, error) {
	if rec.ReleaseCounter == 0 || rec.ReleaseCounter > math.MaxInt64 {
		return AgentRelease{}, errors.New("release_counter out of PostgreSQL bigint range")
	}
	now := s.now().UTC()
	var ub *string
	if isUUIDLiteral(strings.TrimSpace(uploadedBy)) {
		v := strings.TrimSpace(uploadedBy)
		ub = &v
	}
	var id string
	err := s.DB.InInstallation(ctx, false, false, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `INSERT INTO agent_releases
			(key_id, release_counter, version, created_at, expires_at, retire_key_id, manifest_json, manifest_sig, bundle_sha256, storage_path, paused, uploaded_by, uploaded_at)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)
			RETURNING id::text`,
			// #nosec G115 -- rec.ReleaseCounter is checked <= math.MaxInt64 above.
			rec.KeyID, int64(rec.ReleaseCounter), rec.Version, rec.CreatedAt.UTC(), rec.ExpiresAt.UTC(),
			rec.RetireKeyID, manifestJSON, manifestSig, rec.BundleSHA256, storagePath, rec.Paused, ub, now,
		).Scan(&id)
	})
	if err != nil {
		return AgentRelease{}, err
	}
	rec.ID = id
	rec.UploadedAt = now
	return rec, nil
}

func (s *PgStore) GetAgentRelease(ctx context.Context, releaseID string) (AgentRelease, error) {
	if !isUUIDLiteral(strings.TrimSpace(releaseID)) {
		return AgentRelease{}, ErrNotFound
	}
	var r AgentRelease
	var counter int64
	var mfBytes []byte
	err := s.DB.InInstallation(ctx, false, false, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT id::text, key_id, release_counter, version, created_at, expires_at, retire_key_id, bundle_sha256, storage_path, paused, uploaded_at, manifest_json
			FROM agent_releases WHERE id = $1`, releaseID).
			Scan(&r.ID, &r.KeyID, &counter, &r.Version, &r.CreatedAt, &r.ExpiresAt, &r.RetireKeyID, &r.BundleSHA256, &r.StoragePath, &r.Paused, &r.UploadedAt, &mfBytes)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return AgentRelease{}, ErrNotFound
	}
	if err != nil {
		return AgentRelease{}, err
	}
	if counter > 0 {
		r.ReleaseCounter = uint64(counter)
	}
	if mf, perr := release.ParseManifest(mfBytes); perr == nil {
		r.Artifacts = mf.Artifacts
	}
	return r, nil
}

func (s *PgStore) ListAgentReleases(ctx context.Context) ([]AgentRelease, error) {
	now := s.now().UTC()
	out := []AgentRelease{}
	err := s.DB.InInstallation(ctx, false, false, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT id::text, key_id, release_counter, version, created_at, expires_at, retire_key_id, bundle_sha256, paused, uploaded_at, manifest_json
			FROM agent_releases ORDER BY uploaded_at DESC LIMIT 100`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var r AgentRelease
			var counter int64
			var mfBytes []byte
			if err := rows.Scan(&r.ID, &r.KeyID, &counter, &r.Version, &r.CreatedAt, &r.ExpiresAt, &r.RetireKeyID, &r.BundleSHA256, &r.Paused, &r.UploadedAt, &mfBytes); err != nil {
				return err
			}
			if counter > 0 {
				r.ReleaseCounter = uint64(counter)
			}
			r.ExpiryWarning = r.ExpiresAt.Sub(now) <= release.ExpiryWarningWindow
			if mf, perr := release.ParseManifest(mfBytes); perr == nil {
				r.Artifacts = mf.Artifacts
			}
			out = append(out, r)
		}
		return rows.Err()
	})
	return out, err
}

func (s *PgStore) GetReleaseVerifierState(ctx context.Context) (release.VerifierState, error) {
	st := release.VerifierState{
		MaxCounterByKey: make(map[string]uint64),
		RetiredKeys:     make(map[string]bool),
	}
	err := s.DB.InInstallation(ctx, false, false, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT key_id, release_counter, created_at, retire_key_id FROM agent_releases`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var keyID, retireID string
			var counter int64
			var createdAt time.Time
			if err := rows.Scan(&keyID, &counter, &createdAt, &retireID); err != nil {
				return err
			}
			if counter > 0 && uint64(counter) > st.MaxCounterByKey[keyID] {
				st.MaxCounterByKey[keyID] = uint64(counter)
			}
			if retireID != "" {
				st.RetiredKeys[retireID] = true
			}
			if createdAt.UTC().After(st.NewestCreatedAt) {
				st.NewestCreatedAt = createdAt.UTC()
			}
		}
		return rows.Err()
	})
	return st, err
}

func (s *PgStore) GetClientRolloutPolicy(ctx context.Context, clientID string) (ClientRolloutPolicy, error) {
	out := ClientRolloutPolicy{ClientID: clientID, Mode: RolloutModeAutomatic}
	err := s.in(ctx, clientID, func(tx pgx.Tx) error {
		var pinned *string
		err := tx.QueryRow(ctx, `SELECT mode, pinned_release_id::text, updated_at FROM client_rollout_policies WHERE tenant_id = $1`, clientID).
			Scan(&out.Mode, &pinned, &out.UpdatedAt)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		if pinned != nil {
			out.PinnedReleaseID = *pinned
		}
		return nil
	})
	return out, err
}

func (s *PgStore) SaveClientRolloutPolicy(ctx context.Context, p ClientRolloutPolicy, updatedBy string) (ClientRolloutPolicy, error) {
	now := s.now().UTC()
	var ub *string
	if isUUIDLiteral(strings.TrimSpace(updatedBy)) {
		v := strings.TrimSpace(updatedBy)
		ub = &v
	}
	var pinned *string
	if p.Mode == RolloutModePinned {
		v := strings.TrimSpace(p.PinnedReleaseID)
		if !isUUIDLiteral(v) {
			return ClientRolloutPolicy{}, ErrNotFound
		}
		pinned = &v
	}
	err := s.in(ctx, p.ClientID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO client_rollout_policies (tenant_id, mode, pinned_release_id, updated_by, updated_at)
			VALUES ($1, $2, $3, $4, $5)
			ON CONFLICT (tenant_id) DO UPDATE
			SET mode = EXCLUDED.mode, pinned_release_id = EXCLUDED.pinned_release_id, updated_by = EXCLUDED.updated_by, updated_at = EXCLUDED.updated_at`,
			p.ClientID, p.Mode, pinned, ub, now)
		return mapFK(err)
	})
	if err != nil {
		return ClientRolloutPolicy{}, err
	}
	p.UpdatedAt = now
	if p.Mode != RolloutModePinned {
		p.PinnedReleaseID = ""
	}
	return p, nil
}

// --- HTTP handlers ---

func (s *Server) handleListReleases(w http.ResponseWriter, r *http.Request) {
	items, err := s.deps.Store.ListAgentReleases(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to list releases")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"releases": items})
}

// handleUploadRelease accepts an offline-signed release zip from an MSP owner
// after passkey step-up, strictly parses and verifies it in memory (B-047 R2.3),
// persists the verified files and metadata, and writes an audit record.
func (s *Server) handleUploadRelease(w http.ResponseWriter, r *http.Request) {
	_, adm, ok := auth.PrincipalFromContext(r.Context())
	if !ok || adm == nil || adm.Role != auth.RoleOwner {
		writeError(w, http.StatusForbidden, "owner role required to upload agent releases")
		return
	}

	var zipBytes []byte
	var stepUp *auth.ActionStepUpProof

	ct := strings.ToLower(strings.TrimSpace(r.Header.Get("Content-Type")))
	if strings.HasPrefix(ct, "multipart/form-data") {
		r.Body = http.MaxBytesReader(w, r.Body, release.MaxBundleZipBytes+64<<10)
		// #nosec G120 -- r.Body is strictly bounded by http.MaxBytesReader on the line above.
		if err := r.ParseMultipartForm(32 << 20); err != nil {
			writeError(w, http.StatusBadRequest, "invalid multipart upload")
			return
		}
		if r.MultipartForm != nil {
			defer func() { _ = r.MultipartForm.RemoveAll() }()
		}
		f, _, err := r.FormFile("bundle")
		if err != nil {
			writeError(w, http.StatusBadRequest, "missing bundle file field")
			return
		}
		defer func() { _ = f.Close() }()
		data, err := io.ReadAll(io.LimitReader(f, release.MaxBundleZipBytes+1))
		if err != nil || int64(len(data)) > release.MaxBundleZipBytes {
			writeError(w, http.StatusRequestEntityTooLarge, "release bundle exceeds size limit")
			return
		}
		zipBytes = data
		if r.MultipartForm != nil {
			if vals := r.MultipartForm.Value["stepup"]; len(vals) > 0 && strings.TrimSpace(vals[0]) != "" {
				var p auth.ActionStepUpProof
				if err := json.Unmarshal([]byte(strings.TrimSpace(vals[0])), &p); err != nil {
					writeError(w, http.StatusBadRequest, "invalid stepup JSON")
					return
				}
				stepUp = &p
			}
		}
	} else {
		r.Body = http.MaxBytesReader(w, r.Body, release.MaxBundleZipBytes)
		var body struct {
			BundleB64 string                  `json:"bundle_b64"`
			StepUp    *auth.ActionStepUpProof `json:"stepup,omitempty"`
		}
		if err := decodeJSONStrict(r, &body); err != nil {
			writeError(w, http.StatusBadRequest, "invalid JSON body")
			return
		}
		data, err := base64.StdEncoding.DecodeString(strings.TrimSpace(body.BundleB64))
		if err != nil || len(data) == 0 {
			writeError(w, http.StatusBadRequest, "invalid bundle_b64")
			return
		}
		zipBytes = data
		stepUp = body.StepUp
	}

	sum := sha256.Sum256(zipBytes)
	bundleSHA := hex.EncodeToString(sum[:])

	target := stepUpReleaseUploadV1{BundleSHA256: bundleSHA}
	if !s.requireActionStepUp(w, r, StepUpActionReleaseUpload, target, stepUp) {
		return
	}

	keys := release.DefaultPinnedKeys()
	if s.deps.ReleaseKeys != nil {
		keys = *s.deps.ReleaseKeys
	}
	verState, err := s.deps.Store.GetReleaseVerifierState(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to load release verifier state")
		return
	}

	now := time.Now().UTC()
	verified, _, err := release.ParseAndVerifyBundleZip(zipBytes, keys, verState, release.VerifyOptions{
		ServerTime: now,
	})
	if err != nil {
		status := http.StatusBadRequest
		if errors.Is(err, release.ErrRollback) {
			status = http.StatusConflict
		}
		writeError(w, status, err.Error())
		return
	}

	createdAt, _ := time.Parse(time.RFC3339, verified.Manifest.CreatedAt)
	expiresAt, _ := time.Parse(time.RFC3339, verified.Manifest.ExpiresAt)

	storagePath := ""
	if strings.TrimSpace(s.deps.ReleaseStoreDir) != "" {
		dirName := fmt.Sprintf("%s-%d", verified.Manifest.KeyID, verified.Manifest.ReleaseCounter)
		targetDir := filepath.Join(filepath.Clean(s.deps.ReleaseStoreDir), dirName)
		if err := writeVerifiedBundleFiles(targetDir, verified); err != nil {
			writeError(w, http.StatusInternalServerError, "failed to store verified release files")
			return
		}
		storagePath = targetDir
	}

	saved, err := s.deps.Store.SaveAgentRelease(r.Context(), AgentRelease{
		KeyID:          verified.Manifest.KeyID,
		ReleaseCounter: verified.Manifest.ReleaseCounter,
		Version:        verified.Manifest.Version,
		CreatedAt:      createdAt.UTC(),
		ExpiresAt:      expiresAt.UTC(),
		RetireKeyID:    verified.Manifest.RetireKeyID,
		BundleSHA256:   bundleSHA,
		Artifacts:      verified.Manifest.Artifacts,
		ExpiryWarning:  expiresAt.Sub(now) <= release.ExpiryWarningWindow,
	}, verified.ManifestBytes, verified.Signature, storagePath, adm.ID)
	if err != nil {
		writeError(w, http.StatusConflict, "failed to save release: "+err.Error())
		return
	}

	_ = s.deps.Store.AppendAudit(r.Context(), AuditEntry{
		Actor:  adm.Email,
		Action: "release.upload",
		Target: saved.ID,
		Details: map[string]string{
			"version":         saved.Version,
			"key_id":          saved.KeyID,
			"release_counter": fmt.Sprintf("%d", saved.ReleaseCounter),
			"bundle_sha256":   saved.BundleSHA256,
		},
		At: now,
	})

	writeJSON(w, http.StatusCreated, saved)
}

func writeVerifiedBundleFiles(targetDir string, b *release.VerifiedBundle) error {
	if err := os.MkdirAll(targetDir, 0o700); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(targetDir, "manifest.json"), b.ManifestBytes, 0o600); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(targetDir, "manifest.sig"), b.Signature, 0o600); err != nil {
		return err
	}
	for relName, data := range b.Files {
		dst := filepath.Join(targetDir, filepath.FromSlash(relName))
		if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
			return err
		}
		if err := os.WriteFile(dst, data, 0o600); err != nil {
			return err
		}
	}
	return nil
}

func (s *Server) handleGetClientRollout(w http.ResponseWriter, r *http.Request) {
	cid := r.PathValue("clientID")
	p, err := s.deps.Store.GetClientRolloutPolicy(r.Context(), cid)
	if err != nil {
		writeError(w, http.StatusNotFound, "client not found")
		return
	}
	writeJSON(w, http.StatusOK, p)
}

func (s *Server) handleSaveClientRollout(w http.ResponseWriter, r *http.Request) {
	if !requireWriteRole(w, r) {
		return
	}
	cid := r.PathValue("clientID")
	var body struct {
		Mode            string `json:"mode"`
		PinnedReleaseID string `json:"pinned_release_id"`
	}
	if err := decodeJSONStrict(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid rollout policy body")
		return
	}
	mode := strings.ToLower(strings.TrimSpace(body.Mode))
	if mode != RolloutModeAutomatic && mode != RolloutModePinned && mode != RolloutModePaused {
		writeError(w, http.StatusBadRequest, "mode must be automatic, pinned, or paused")
		return
	}
	pinnedID := strings.TrimSpace(body.PinnedReleaseID)
	if mode == RolloutModePinned && pinnedID == "" {
		writeError(w, http.StatusBadRequest, "pinned_release_id is required when mode is pinned")
		return
	}
	if mode != RolloutModePinned {
		pinnedID = ""
	}

	actorID := ""
	actorEmail := "system"
	if _, adm, ok := auth.PrincipalFromContext(r.Context()); ok {
		actorID = adm.ID
		if strings.TrimSpace(adm.Email) != "" {
			actorEmail = adm.Email
		}
	}
	saved, err := s.deps.Store.SaveClientRolloutPolicy(r.Context(), ClientRolloutPolicy{
		ClientID:        cid,
		Mode:            mode,
		PinnedReleaseID: pinnedID,
	}, actorID)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			writeError(w, http.StatusNotFound, "client or pinned release not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to save rollout policy")
		return
	}

	_ = s.deps.Store.AppendAudit(r.Context(), AuditEntry{
		ClientID: cid,
		Actor:    actorEmail,
		Action:   "rollout.update",
		Target:   cid,
		Details: map[string]string{
			"mode":              saved.Mode,
			"pinned_release_id": saved.PinnedReleaseID,
		},
		At: time.Now().UTC(),
	})

	writeJSON(w, http.StatusOK, saved)
}
