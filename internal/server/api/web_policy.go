// SPDX-License-Identifier: AGPL-3.0-only
package api

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/ruru-security/ruru/internal/server/auth"
)

const (
	webPolicyMaxListEntries = 5000
	webPolicyMaxReasonChars = 200
)

// WebPolicy represents a web filtering policy for a Client or a specific device.
type WebPolicy struct {
	ID                   string          `json:"id"`
	ClientID             string          `json:"client_id"`
	ClientName           string          `json:"client_name,omitempty"`
	DeviceID             string          `json:"device_id,omitempty"`
	DeviceHostname       string          `json:"device_hostname,omitempty"`
	Scope                string          `json:"scope"` // "client" or "device"
	Mode                 string          `json:"mode"`  // "off", "audit", "block"
	Feeds                []string        `json:"feeds"`
	BlockList            []string        `json:"block_list"`
	AllowList            []string        `json:"allow_list"`
	Categories           map[string]bool `json:"categories"`
	AllowLocalExceptions bool            `json:"allow_local_exceptions"`
	Version              int64           `json:"version"`
	UpdatedBy            string          `json:"updated_by"`
	UpdatedByID          string          `json:"updated_by_id,omitempty"`
	UpdatedAt            time.Time       `json:"updated_at"`
}

// WebPolicyCategories holds the available category presets.
var WebPolicyCategories = map[string]string{
	"social_media": "Social media (Facebook, Instagram, TikTok, etc.)",
	"video":        "Video streaming (YouTube, Netflix, Twitch, etc.)",
	"adult":        "Adult content",
	"gambling":     "Gambling and betting",
	"malware":      "Malware and phishing (threat feeds)",
	"phishing":     "Phishing and fraud",
}

// WebPolicyCategoryMeta holds metadata for a category preset.
type WebPolicyCategoryMeta struct {
	ID          string `json:"id"`
	Label       string `json:"label"`
	Description string `json:"description"`
}

// WebPolicyCategoryMetas holds the available category presets with descriptions.
var WebPolicyCategoryMetas = []WebPolicyCategoryMeta{
	{ID: "malware", Label: "Malware and phishing (threat feeds)", Description: "Blocks known malicious and phishing domains from threat intelligence feeds"},
	{ID: "phishing", Label: "Phishing and fraud", Description: "Blocks domains associated with phishing and fraud campaigns"},
	{ID: "social_media", Label: "Social media", Description: "Blocks major social media platforms (Facebook, Instagram, TikTok, etc.)"},
	{ID: "video", Label: "Video streaming", Description: "Blocks video streaming sites (YouTube, Netflix, Twitch, etc.)"},
	{ID: "adult", Label: "Adult content", Description: "Blocks adult and explicit content sites"},
	{ID: "gambling", Label: "Gambling and betting", Description: "Blocks gambling and betting sites"},
}

// MemStore implementation -----------------------------------------------------

func (m *MemStore) getWebPolicyKey(clientID, deviceID string) string {
	if deviceID != "" {
		return clientID + "|" + deviceID
	}
	return clientID + "|"
}

func (m *MemStore) GetWebPolicy(_ context.Context, clientID, deviceID string) (WebPolicy, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if _, ok := m.clients[clientID]; !ok {
		return WebPolicy{}, ErrNotFound
	}
	key := m.getWebPolicyKey(clientID, deviceID)
	if m.webPolicies == nil {
		return WebPolicy{}, ErrNotFound
	}
	pol, ok := m.webPolicies[key]
	if !ok {
		return WebPolicy{}, ErrNotFound
	}
	return pol, nil
}

func (m *MemStore) UpsertWebPolicy(_ context.Context, rec WebPolicy) (WebPolicy, error) {
	if rec.ID == "" {
		id, err := newUUIDv4()
		if err != nil {
			return WebPolicy{}, err
		}
		rec.ID = id
	}
	if rec.UpdatedAt.IsZero() {
		rec.UpdatedAt = time.Now().UTC()
	}
	if rec.Version == 0 {
		rec.Version = 1
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.clients[rec.ClientID]; !ok {
		return WebPolicy{}, ErrNotFound
	}
	if rec.DeviceID != "" {
		devs := m.devices[rec.ClientID]
		if devs == nil {
			return WebPolicy{}, ErrNotFound
		}
		if _, ok := devs[rec.DeviceID]; !ok {
			return WebPolicy{}, ErrNotFound
		}
	}
	if m.webPolicies == nil {
		m.webPolicies = make(map[string]WebPolicy)
	}
	key := m.getWebPolicyKey(rec.ClientID, rec.DeviceID)
	// Increment version on update
	if existing, ok := m.webPolicies[key]; ok {
		rec.Version = existing.Version + 1
	}
	m.webPolicies[key] = rec
	return rec, nil
}

func (m *MemStore) ListWebPolicies(_ context.Context, clientID string) ([]WebPolicy, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if clientID != "" {
		if _, ok := m.clients[clientID]; !ok {
			return nil, ErrNotFound
		}
	}
	out := make([]WebPolicy, 0)
	for _, pol := range m.webPolicies {
		if clientID != "" && pol.ClientID != clientID {
			continue
		}
		out = append(out, pol)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Scope != out[j].Scope {
			return out[i].Scope < out[j].Scope
		}
		return out[i].UpdatedAt.After(out[j].UpdatedAt)
	})
	return out, nil
}

func (m *MemStore) GetTenantEdition(_ context.Context, tenantID string) (string, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if c, ok := m.clients[tenantID]; ok {
		if c.Edition != "" {
			return c.Edition, nil
		}
		return "standard", nil
	}
	return "", ErrNotFound
}

// PgStore implementation ------------------------------------------------------

const webPolicyCols = `id::text, tenant_id::text, client_id::text, COALESCE(device_id::text, ''),
	scope, mode, feeds, block_list, allow_list, categories, allow_local_exceptions,
	version, updated_by, COALESCE(updated_by_id::text, ''), updated_at`

func scanWebPolicy(row pgx.Row) (WebPolicy, error) {
	var rec WebPolicy
	var feedsJSON, categoriesJSON []byte
	var tenantID string
	err := row.Scan(
		&rec.ID,
		&tenantID,
		&rec.ClientID,
		&rec.DeviceID,
		&rec.Scope,
		&rec.Mode,
		&feedsJSON,
		&rec.BlockList,
		&rec.AllowList,
		&categoriesJSON,
		&rec.AllowLocalExceptions,
		&rec.Version,
		&rec.UpdatedBy,
		&rec.UpdatedByID,
		&rec.UpdatedAt,
	)
	if err != nil {
		return WebPolicy{}, err
	}
	// Parse feeds JSON array
	if len(feedsJSON) > 0 && string(feedsJSON) != "null" {
		// Simple parsing for string array
		// In production, use a proper JSON unmarshal
		rec.Feeds = parseStringArray(string(feedsJSON))
	}
	// Parse categories JSON object
	if len(categoriesJSON) > 0 && string(categoriesJSON) != "null" {
		rec.Categories = parseCategoriesJSON(string(categoriesJSON))
	}
	return rec, nil
}

func parseStringArray(s string) []string {
	var out []string
	if err := json.Unmarshal([]byte(s), &out); err != nil {
		return []string{}
	}
	return out
}

func parseCategoriesJSON(s string) map[string]bool {
	var out map[string]bool
	if err := json.Unmarshal([]byte(s), &out); err != nil {
		return map[string]bool{}
	}
	return out
}

func (s *PgStore) GetWebPolicy(ctx context.Context, clientID, deviceID string) (WebPolicy, error) {
	if !isUUIDLiteral(clientID) {
		return WebPolicy{}, ErrNotFound
	}
	if deviceID != "" && !isUUIDLiteral(deviceID) {
		return WebPolicy{}, ErrNotFound
	}
	var out WebPolicy
	err := s.in(ctx, clientID, func(tx pgx.Tx) error {
		var deviceArg any
		if deviceID != "" {
			deviceArg = deviceID
		}
		row := tx.QueryRow(ctx, `
			SELECT `+webPolicyCols+`
			  FROM web_policies
			 WHERE tenant_id = $1::uuid
			   AND client_id = $2::uuid
			   AND COALESCE(device_id, '00000000-0000-0000-0000-000000000000'::uuid) = COALESCE($3::uuid, '00000000-0000-0000-0000-000000000000'::uuid)`,
			clientID, clientID, deviceArg,
		)
		var scanErr error
		out, scanErr = scanWebPolicy(row)
		return scanErr
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return WebPolicy{}, ErrNotFound
	}
	return out, err
}

func (s *PgStore) UpsertWebPolicy(ctx context.Context, rec WebPolicy) (WebPolicy, error) {
	if !isUUIDLiteral(rec.ClientID) {
		return WebPolicy{}, ErrNotFound
	}
	if rec.DeviceID != "" && !isUUIDLiteral(rec.DeviceID) {
		return WebPolicy{}, ErrNotFound
	}
	if rec.ID == "" {
		id, err := newUUIDv4()
		if err != nil {
			return WebPolicy{}, err
		}
		rec.ID = id
	}
	if rec.UpdatedAt.IsZero() {
		rec.UpdatedAt = s.now().UTC()
	}
	if rec.Version == 0 {
		rec.Version = 1
	}
	var devArg any
	if rec.DeviceID != "" {
		devArg = rec.DeviceID
	}
	var updatedByIDArg any
	if isUUIDLiteral(rec.UpdatedByID) {
		updatedByIDArg = rec.UpdatedByID
	}
	var out WebPolicy
	err := s.in(ctx, rec.ClientID, func(tx pgx.Tx) error {
		// Verify target Client (and optional device inside this Client) exists under RLS.
		var foundTenant string
		if err := tx.QueryRow(ctx, `SELECT id::text FROM tenants WHERE id = $1::uuid`, rec.ClientID).Scan(&foundTenant); err != nil {
			return err
		}
		if rec.DeviceID != "" {
			var foundDev string
			if err := tx.QueryRow(ctx, `SELECT id::text FROM devices WHERE tenant_id = $1::uuid AND id = $2::uuid AND status <> 'revoked'`, rec.ClientID, rec.DeviceID).Scan(&foundDev); err != nil {
				return err
			}
		}
		// Check current version for optimistic locking
		var currentVersion int64
		err := tx.QueryRow(ctx, `
			SELECT version FROM web_policies
			 WHERE tenant_id = $1::uuid
			   AND client_id = $2::uuid
			   AND COALESCE(device_id, '00000000-0000-0000-0000-000000000000'::uuid) = COALESCE($3::uuid, '00000000-0000-0000-0000-000000000000'::uuid)`,
			rec.ClientID, rec.ClientID, devArg,
		).Scan(&currentVersion)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		if !errors.Is(err, pgx.ErrNoRows) && rec.Version != currentVersion {
			return errors.New("policy version conflict: another update has been applied")
		}
		newVersion := currentVersion + 1

		feedsJSON := toJSONArray(rec.Feeds)
		categoriesJSON := toCategoriesJSON(rec.Categories)

		row := tx.QueryRow(ctx, `
			INSERT INTO web_policies (
				id, tenant_id, client_id, device_id, scope, mode, feeds,
				block_list, allow_list, categories, allow_local_exceptions,
				version, updated_by, updated_by_id, updated_at
			) VALUES (
				$1::uuid, $2::uuid, $3::uuid, $4::uuid, $5, $6, $7,
				$8, $9, $10, $11,
				$12, $13, $14::uuid, $15
			)
			ON CONFLICT (tenant_id, client_id, (COALESCE(device_id, '00000000-0000-0000-0000-000000000000'::uuid))) DO UPDATE SET
				scope = EXCLUDED.scope,
				mode = EXCLUDED.mode,
				feeds = EXCLUDED.feeds,
				block_list = EXCLUDED.block_list,
				allow_list = EXCLUDED.allow_list,
				categories = EXCLUDED.categories,
				allow_local_exceptions = EXCLUDED.allow_local_exceptions,
				version = EXCLUDED.version,
				updated_by = EXCLUDED.updated_by,
				updated_by_id = EXCLUDED.updated_by_id,
				updated_at = EXCLUDED.updated_at
			RETURNING `+webPolicyCols,
			rec.ID, rec.ClientID, rec.ClientID, devArg, rec.Scope, rec.Mode,
			feedsJSON, rec.BlockList, rec.AllowList, categoriesJSON,
			rec.AllowLocalExceptions, newVersion,
			clip(rec.UpdatedBy, 254), updatedByIDArg, rec.UpdatedAt,
		)
		var scanErr error
		out, scanErr = scanWebPolicy(row)
		return scanErr
	})
	if errors.Is(err, pgx.ErrNoRows) || (err == nil && out.ID == "") {
		return WebPolicy{}, ErrNotFound
	}
	return out, err
}

func (s *PgStore) ListWebPolicies(ctx context.Context, clientID string) ([]WebPolicy, error) {
	if clientID != "" && !isUUIDLiteral(clientID) {
		return nil, ErrNotFound
	}
	out := []WebPolicy{}
	err := s.in(ctx, clientID, func(tx pgx.Tx) error {
		var rows pgx.Rows
		var err error
		if clientID != "" {
			rows, err = tx.Query(ctx, `
				SELECT `+webPolicyCols+`
				  FROM web_policies
				 WHERE tenant_id = $1::uuid
				 ORDER BY scope ASC, updated_at DESC`, clientID)
		} else {
			rows, err = tx.Query(ctx, `
				SELECT `+webPolicyCols+`
				  FROM web_policies
				 ORDER BY tenant_id, client_id, scope ASC, updated_at DESC`)
		}
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			rec, scanErr := scanWebPolicy(rows)
			if scanErr != nil {
				return scanErr
			}
			out = append(out, rec)
		}
		return rows.Err()
	})
	return out, err
}

func (s *PgStore) GetTenantEdition(ctx context.Context, tenantID string) (string, error) {
	var edition string
	err := s.in(ctx, tenantID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT edition FROM tenants WHERE id = $1::uuid`, tenantID).Scan(&edition)
	})
	if err != nil {
		return "", err
	}
	return edition, nil
}

func toJSONArray(arr []string) string {
	if len(arr) == 0 {
		return "[]"
	}
	data, err := json.Marshal(arr)
	if err != nil {
		return "[]"
	}
	return string(data)
}

func toCategoriesJSON(cats map[string]bool) string {
	if len(cats) == 0 {
		return "{}"
	}
	data, err := json.Marshal(cats)
	if err != nil {
		return "{}"
	}
	return string(data)
}

// HTTP handlers ---------------------------------------------------------------

func (s *Server) enrichWebPolicies(items []WebPolicy, clientsByID map[string]string, devicesByID map[string]string) []WebPolicy {
	out := make([]WebPolicy, 0, len(items))
	for _, item := range items {
		if cname := clientsByID[item.ClientID]; cname != "" {
			item.ClientName = cname
		}
		if item.DeviceID != "" {
			if dname := devicesByID[item.DeviceID]; dname != "" {
				item.DeviceHostname = dname
			}
		}
		out = append(out, item)
	}
	return out
}

func (s *Server) handleGetClientWebPolicy(w http.ResponseWriter, r *http.Request) {
	clientID := strings.TrimSpace(r.PathValue("clientID"))
	pol, err := s.deps.Store.GetWebPolicy(r.Context(), clientID, "")
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			// Return default policy
			pol = WebPolicy{
				ID:         "",
				ClientID:   clientID,
				Scope:      "client",
				Mode:       "off",
				Feeds:      []string{},
				BlockList:  []string{},
				AllowList:  []string{},
				Categories: map[string]bool{},
				Version:    0,
			}
		} else {
			writeError(w, http.StatusInternalServerError, "failed to load web policy")
			return
		}
	}
	c, _ := s.deps.Store.GetClient(r.Context(), clientID)
	enriched := s.enrichWebPolicies([]WebPolicy{pol}, map[string]string{c.ID: c.Name}, map[string]string{})
	writeJSON(w, http.StatusOK, enriched[0])
}

func (s *Server) handleGetDeviceWebPolicy(w http.ResponseWriter, r *http.Request) {
	clientID := strings.TrimSpace(r.PathValue("clientID"))
	deviceID := strings.TrimSpace(r.PathValue("deviceID"))
	pol, err := s.deps.Store.GetWebPolicy(r.Context(), clientID, deviceID)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			// Return default policy inheriting from client
			clientPol, _ := s.deps.Store.GetWebPolicy(r.Context(), clientID, "")
			pol = WebPolicy{
				ID:                   "",
				ClientID:             clientID,
				DeviceID:             deviceID,
				Scope:                "device",
				Mode:                 "off",
				Feeds:                []string{},
				BlockList:            []string{},
				AllowList:            []string{},
				Categories:           map[string]bool{},
				AllowLocalExceptions: false,
				Version:              0,
			}
			if clientPol.ID != "" {
				pol.Mode = clientPol.Mode
				pol.Feeds = clientPol.Feeds
				pol.BlockList = clientPol.BlockList
				pol.AllowList = clientPol.AllowList
				pol.Categories = clientPol.Categories
				pol.AllowLocalExceptions = clientPol.AllowLocalExceptions
			}
		} else {
			writeError(w, http.StatusInternalServerError, "failed to load web policy")
			return
		}
	}
	c, _ := s.deps.Store.GetClient(r.Context(), clientID)
	d, _ := s.deps.Store.GetDevice(r.Context(), clientID, deviceID)
	enriched := s.enrichWebPolicies([]WebPolicy{pol}, map[string]string{c.ID: c.Name}, map[string]string{deviceID: d.Hostname})
	writeJSON(w, http.StatusOK, enriched[0])
}

func (s *Server) handleListClientWebPolicies(w http.ResponseWriter, r *http.Request) {
	clientID := strings.TrimSpace(r.PathValue("clientID"))
	pols, err := s.deps.Store.ListWebPolicies(r.Context(), clientID)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			writeError(w, http.StatusNotFound, "client not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to list web policies")
		return
	}
	c, _ := s.deps.Store.GetClient(r.Context(), clientID)
	devs, _ := s.deps.Store.ListDevices(r.Context(), clientID)
	devicesByID := make(map[string]string, len(devs))
	for _, d := range devs {
		devicesByID[d.ID] = d.Hostname
	}
	enriched := s.enrichWebPolicies(pols, map[string]string{c.ID: c.Name}, devicesByID)
	writeJSON(w, http.StatusOK, map[string]any{"policies": enriched})
}

func validateDomainList(list []string, maxEntries int) ([]string, error) {
	seen := make(map[string]bool)
	out := make([]string, 0, len(list))
	for _, d := range list {
		trimmed := strings.TrimSpace(strings.ToLower(d))
		if trimmed == "" {
			continue
		}
		// Basic domain validation
		if len(trimmed) > 253 {
			return nil, errors.New("domain name too long (max 253 characters)")
		}
		if strings.Contains(trimmed, "..") || strings.HasPrefix(trimmed, ".") || strings.HasSuffix(trimmed, ".") {
			return nil, errors.New("invalid domain format: " + trimmed)
		}
		// Check for punycode
		if !seen[trimmed] {
			seen[trimmed] = true
			out = append(out, trimmed)
		}
		if len(out) >= maxEntries {
			break
		}
	}
	return out, nil
}

func (s *Server) handleUpsertClientWebPolicy(w http.ResponseWriter, r *http.Request) {
	if !requireWriteRole(w, r) {
		return
	}
	clientID := strings.TrimSpace(r.PathValue("clientID"))
	var body struct {
		Mode                 string                  `json:"mode"`
		Feeds                []string                `json:"feeds,omitempty"`
		BlockList            []string                `json:"block_list,omitempty"`
		AllowList            []string                `json:"allow_list,omitempty"`
		Categories           map[string]bool         `json:"categories,omitempty"`
		AllowLocalExceptions bool                    `json:"allow_local_exceptions,omitempty"`
		Version              int64                   `json:"version"`
		StepUp               *auth.ActionStepUpProof `json:"stepup,omitempty"`
	}
	if err := decodeJSONStrict(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid policy payload")
		return
	}
	mode := strings.TrimSpace(body.Mode)
	if mode != "off" && mode != "audit" && mode != "block" {
		writeError(w, http.StatusBadRequest, "mode must be 'off', 'audit', or 'block'")
		return
	}
	if len(body.Feeds) > 20 {
		writeError(w, http.StatusBadRequest, "maximum 20 feeds allowed")
		return
	}
	blockList, err := validateDomainList(body.BlockList, webPolicyMaxListEntries)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	allowList, err := validateDomainList(body.AllowList, webPolicyMaxListEntries)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	categories := body.Categories
	if categories == nil {
		categories = map[string]bool{}
	}
	for cat := range categories {
		if _, ok := WebPolicyCategories[cat]; !ok {
			writeError(w, http.StatusBadRequest, "unknown category: "+cat)
			return
		}
	}

	if body.AllowLocalExceptions {
		edition, err := s.deps.Store.GetTenantEdition(r.Context(), clientID)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "failed to check tenant edition")
			return
		}
		if edition != "home" {
			writeError(w, http.StatusBadRequest, "allow_local_exceptions is only allowed for Home edition tenants")
			return
		}
	}

	clientRec, err := s.deps.Store.GetClient(r.Context(), clientID)
	if err != nil {
		writeError(w, http.StatusNotFound, "client not found")
		return
	}

	target := stepUpWebPolicyUpdateV1{
		ClientID: clientID,
		Scope:    "client",
		Mode:     mode,
		Version:  body.Version,
	}
	if !s.requireActionStepUp(w, r, StepUpActionWebPolicyUpdate, target, body.StepUp) {
		return
	}

	_, adm, ok := auth.PrincipalFromContext(r.Context())
	if !ok || adm == nil {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	now := s.serverNow()
	created, err := s.deps.Store.UpsertWebPolicy(r.Context(), WebPolicy{
		ClientID:             clientID,
		Scope:                "client",
		Mode:                 mode,
		Feeds:                body.Feeds,
		BlockList:            blockList,
		AllowList:            allowList,
		Categories:           categories,
		AllowLocalExceptions: body.AllowLocalExceptions,
		Version:              target.Version,
		UpdatedBy:            adm.Email,
		UpdatedByID:          adm.ID,
		UpdatedAt:            now,
	})
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			writeError(w, http.StatusNotFound, "client not found")
			return
		}
		if strings.Contains(err.Error(), "version conflict") {
			writeError(w, http.StatusConflict, "policy was modified by another user; please reload and try again")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to save web policy")
		return
	}

	auditCtx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 3*time.Second)
	defer cancel()
	if err := s.deps.Store.AppendAudit(auditCtx, AuditEntry{
		ClientID: clientID,
		Actor:    adm.Email,
		Action:   "web.policy.updated",
		Target:   created.ID,
		Details: map[string]string{
			"scope":     "client",
			"mode":      mode,
			"version":   strconv.FormatInt(created.Version, 10),
			"source_ip": s.clientIPForAudit(r),
		},
		At: now,
	}); err != nil {
		log.Printf("audit: failed to record web.policy.updated: %v", err)
	}

	enriched := s.enrichWebPolicies(
		[]WebPolicy{created},
		map[string]string{clientRec.ID: clientRec.Name},
		map[string]string{},
	)
	writeJSON(w, http.StatusOK, enriched[0])
}

func (s *Server) handleUpsertDeviceWebPolicy(w http.ResponseWriter, r *http.Request) {
	if !requireWriteRole(w, r) {
		return
	}
	clientID := strings.TrimSpace(r.PathValue("clientID"))
	deviceID := strings.TrimSpace(r.PathValue("deviceID"))
	var body struct {
		Mode                 string                  `json:"mode"`
		Feeds                []string                `json:"feeds,omitempty"`
		BlockList            []string                `json:"block_list,omitempty"`
		AllowList            []string                `json:"allow_list,omitempty"`
		Categories           map[string]bool         `json:"categories,omitempty"`
		AllowLocalExceptions bool                    `json:"allow_local_exceptions,omitempty"`
		Version              int64                   `json:"version"`
		StepUp               *auth.ActionStepUpProof `json:"stepup,omitempty"`
	}
	if err := decodeJSONStrict(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid policy payload")
		return
	}
	mode := strings.TrimSpace(body.Mode)
	if mode != "off" && mode != "audit" && mode != "block" {
		writeError(w, http.StatusBadRequest, "mode must be 'off', 'audit', or 'block'")
		return
	}
	if len(body.Feeds) > 20 {
		writeError(w, http.StatusBadRequest, "maximum 20 feeds allowed")
		return
	}
	blockList, err := validateDomainList(body.BlockList, webPolicyMaxListEntries)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	allowList, err := validateDomainList(body.AllowList, webPolicyMaxListEntries)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	categories := body.Categories
	if categories == nil {
		categories = map[string]bool{}
	}
	for cat := range categories {
		if _, ok := WebPolicyCategories[cat]; !ok {
			writeError(w, http.StatusBadRequest, "unknown category: "+cat)
			return
		}
	}

	if body.AllowLocalExceptions {
		edition, err := s.deps.Store.GetTenantEdition(r.Context(), clientID)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "failed to check tenant edition")
			return
		}
		if edition != "home" {
			writeError(w, http.StatusBadRequest, "allow_local_exceptions is only allowed for Home edition tenants")
			return
		}
	}

	_, _ = s.deps.Store.GetClient(r.Context(), clientID)
	var dev Device
	dev, err = s.deps.Store.GetDevice(r.Context(), clientID, deviceID)
	if err != nil {
		writeError(w, http.StatusNotFound, "device not found in this client")
		return
	}

	target := stepUpWebPolicyUpdateV1{
		ClientID: clientID,
		DeviceID: deviceID,
		Scope:    "device",
		Mode:     mode,
		Version:  body.Version,
	}
	if !s.requireActionStepUp(w, r, StepUpActionWebPolicyUpdate, target, body.StepUp) {
		return
	}

	_, adm, ok := auth.PrincipalFromContext(r.Context())
	if !ok || adm == nil {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	now := s.serverNow()
	created, err := s.deps.Store.UpsertWebPolicy(r.Context(), WebPolicy{
		ClientID:             clientID,
		DeviceID:             deviceID,
		Scope:                "device",
		Mode:                 mode,
		Feeds:                body.Feeds,
		BlockList:            blockList,
		AllowList:            allowList,
		Categories:           categories,
		AllowLocalExceptions: body.AllowLocalExceptions,
		Version:              target.Version,
		UpdatedBy:            adm.Email,
		UpdatedByID:          adm.ID,
		UpdatedAt:            now,
	})
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			writeError(w, http.StatusNotFound, "client or device not found")
			return
		}
		if strings.Contains(err.Error(), "version conflict") {
			writeError(w, http.StatusConflict, "policy was modified by another user; please reload and try again")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to save web policy")
		return
	}

	auditCtx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 3*time.Second)
	defer cancel()
	if err := s.deps.Store.AppendAudit(auditCtx, AuditEntry{
		ClientID: clientID,
		Actor:    adm.Email,
		Action:   "web.policy.updated",
		Target:   created.ID,
		Details: map[string]string{
			"scope":     "device",
			"device_id": deviceID,
			"mode":      mode,
			"version":   strconv.FormatInt(created.Version, 10),
			"source_ip": s.clientIPForAudit(r),
		},
		At: now,
	}); err != nil {
		log.Printf("audit: failed to record web.policy.updated: %v", err)
	}

	clientRec, _ := s.deps.Store.GetClient(r.Context(), clientID)
	clientName := clientRec.Name
	enriched := s.enrichWebPolicies(
		[]WebPolicy{created},
		map[string]string{clientID: clientName},
		map[string]string{deviceID: dev.Hostname},
	)
	writeJSON(w, http.StatusOK, enriched[0])
}

func (s *Server) handleGetWebPolicyCategories(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"categories": WebPolicyCategoryMetas})
}
