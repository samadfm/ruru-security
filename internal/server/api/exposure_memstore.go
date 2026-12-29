// SPDX-License-Identifier: AGPL-3.0-only
package api

import (
	"context"
	"sort"
	"strings"
	"time"
)

func (m *MemStore) ListClientDomains(_ context.Context, clientID string) ([]ClientDomain, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if _, ok := m.clients[clientID]; !ok {
		return nil, ErrNotFound
	}
	domainsMap := m.clientDomains[clientID]
	out := make([]ClientDomain, 0, len(domainsMap))
	for _, d := range domainsMap {
		out = append(out, d)
	}
	sort.Slice(out, func(i, j int) bool {
		return strings.ToLower(out[i].Domain) < strings.ToLower(out[j].Domain)
	})
	return out, nil
}

func (m *MemStore) GetClientDomain(_ context.Context, clientID, domainID string) (ClientDomain, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if _, ok := m.clients[clientID]; !ok {
		return ClientDomain{}, ErrNotFound
	}
	if d, ok := m.clientDomains[clientID][domainID]; ok {
		return d, nil
	}
	return ClientDomain{}, ErrNotFound
}

func (m *MemStore) CreateClientDomain(_ context.Context, d ClientDomain) (ClientDomain, error) {
	id, err := newUUIDv4()
	if err != nil {
		return ClientDomain{}, err
	}
	trimmed := strings.TrimSpace(strings.ToLower(d.Domain))
	if d.VerificationToken == "" {
		token, err := generateVerificationToken()
		if err != nil {
			return ClientDomain{}, err
		}
		d.VerificationToken = token
	}
	now := time.Now().UTC()
	rec := ClientDomain{
		ID:                 id,
		ClientID:           d.ClientID,
		Domain:             trimmed,
		DisplayName:        d.DisplayName,
		VerificationStatus: d.VerificationStatus,
		VerificationToken:  d.VerificationToken,
		CreatedBy:          d.CreatedBy,
		CreatedAt:          now,
		UpdatedAt:          now,
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.clients[d.ClientID]; !ok {
		return ClientDomain{}, ErrNotFound
	}
	if m.clientDomains == nil {
		m.clientDomains = make(map[string]map[string]ClientDomain)
	}
	if m.clientDomains[d.ClientID] == nil {
		m.clientDomains[d.ClientID] = make(map[string]ClientDomain)
	}
	for _, existing := range m.clientDomains[d.ClientID] {
		if strings.ToLower(existing.Domain) == trimmed {
			return ClientDomain{}, ErrConflict
		}
	}
	m.clientDomains[d.ClientID][id] = rec
	return rec, nil
}

func (m *MemStore) UpdateClientDomain(_ context.Context, d ClientDomain) (ClientDomain, error) {
	trimmed := strings.TrimSpace(d.DisplayName)

	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.clients[d.ClientID]; !ok {
		return ClientDomain{}, ErrNotFound
	}
	cur, ok := m.clientDomains[d.ClientID][d.ID]
	if !ok {
		return ClientDomain{}, ErrNotFound
	}
	cur.DisplayName = trimmed
	cur.VerificationStatus = d.VerificationStatus
	cur.UpdatedAt = time.Now().UTC()
	m.clientDomains[d.ClientID][d.ID] = cur
	return cur, nil
}

func (m *MemStore) DeleteClientDomain(_ context.Context, clientID, domainID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.clients[clientID]; !ok {
		return ErrNotFound
	}
	if _, ok := m.clientDomains[clientID][domainID]; !ok {
		return ErrNotFound
	}
	delete(m.clientDomains[clientID], domainID)
	return nil
}

func (m *MemStore) UpdateClientDomainVerification(_ context.Context, clientID, domainID, status, verifiedBy string) (ClientDomain, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.clients[clientID]; !ok {
		return ClientDomain{}, ErrNotFound
	}
	cur, ok := m.clientDomains[clientID][domainID]
	if !ok {
		return ClientDomain{}, ErrNotFound
	}
	now := time.Now().UTC()
	cur.VerificationStatus = status
	cur.VerifiedAt = &now
	cur.VerifiedBy = verifiedBy
	cur.UpdatedAt = now
	m.clientDomains[clientID][domainID] = cur
	return cur, nil
}

func (m *MemStore) UpdateClientDomainLastCheck(_ context.Context, clientID, domainID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.clients[clientID]; !ok {
		return ErrNotFound
	}
	if d, ok := m.clientDomains[clientID][domainID]; ok {
		now := time.Now().UTC()
		d.LastCheckAt = &now
		d.UpdatedAt = now
		m.clientDomains[clientID][domainID] = d
	}
	return nil
}

func (m *MemStore) ListDomainCheckResults(_ context.Context, clientID, domainID string) ([]DomainCheckResult, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if _, ok := m.clients[clientID]; !ok {
		return nil, ErrNotFound
	}
	checksMap := m.domainCheckResults[clientID]
	out := make([]DomainCheckResult, 0, len(checksMap))
	for _, c := range checksMap {
		if c.DomainID == domainID {
			out = append(out, c)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].CheckType != out[j].CheckType {
			return out[i].CheckType < out[j].CheckType
		}
		return out[i].StartedAt.After(out[j].StartedAt)
	})
	return out, nil
}

func (m *MemStore) CreateDomainCheckResult(_ context.Context, r DomainCheckResult) (DomainCheckResult, error) {
	id, err := newUUIDv4()
	if err != nil {
		return DomainCheckResult{}, err
	}
	now := time.Now().UTC()
	rec := DomainCheckResult{
		ID:           id,
		ClientID:     r.ClientID,
		DomainID:     r.DomainID,
		CheckType:    r.CheckType,
		Status:       r.Status,
		Summary:      r.Summary,
		Detail:       r.Detail,
		ErrorMessage: r.ErrorMessage,
		StartedAt:    r.StartedAt,
		CompletedAt:  r.CompletedAt,
		CacheUntil:   r.CacheUntil,
		CreatedAt:    now,
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.clients[r.ClientID]; !ok {
		return DomainCheckResult{}, ErrNotFound
	}
	if m.domainCheckResults == nil {
		m.domainCheckResults = make(map[string]map[string]DomainCheckResult)
	}
	if m.domainCheckResults[r.ClientID] == nil {
		m.domainCheckResults[r.ClientID] = make(map[string]DomainCheckResult)
	}
	m.domainCheckResults[r.ClientID][id] = rec
	return rec, nil
}

func (m *MemStore) GetLatestDomainCheckResult(_ context.Context, clientID, domainID string, checkType string) (DomainCheckResult, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if _, ok := m.clients[clientID]; !ok {
		return DomainCheckResult{}, ErrNotFound
	}
	checksMap := m.domainCheckResults[clientID]
	var latest DomainCheckResult
	found := false
	for _, c := range checksMap {
		if c.DomainID == domainID && c.CheckType == checkType {
			if !found || c.StartedAt.After(latest.StartedAt) {
				latest = c
				found = true
			}
		}
	}
	if !found {
		return DomainCheckResult{}, ErrNotFound
	}
	return latest, nil
}

func (m *MemStore) UpdateDomainCheckResult(_ context.Context, r DomainCheckResult) (DomainCheckResult, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.clients[r.ClientID]; !ok {
		return DomainCheckResult{}, ErrNotFound
	}
	if _, ok := m.domainCheckResults[r.ClientID][r.ID]; !ok {
		return DomainCheckResult{}, ErrNotFound
	}
	m.domainCheckResults[r.ClientID][r.ID] = r
	return r, nil
}

func (m *MemStore) ListExternalBreachConnectors(_ context.Context, clientID string) ([]ExternalBreachConnector, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if _, ok := m.clients[clientID]; !ok {
		return nil, ErrNotFound
	}
	connMap := m.externalBreachConnectors[clientID]
	out := make([]ExternalBreachConnector, 0, len(connMap))
	for _, c := range connMap {
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].CreatedAt.After(out[j].CreatedAt)
	})
	return out, nil
}

func (m *MemStore) GetExternalBreachConnector(_ context.Context, clientID, connectorID string) (ExternalBreachConnector, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if _, ok := m.clients[clientID]; !ok {
		return ExternalBreachConnector{}, ErrNotFound
	}
	if c, ok := m.externalBreachConnectors[clientID][connectorID]; ok {
		return c, nil
	}
	return ExternalBreachConnector{}, ErrNotFound
}

func (m *MemStore) CreateExternalBreachConnector(_ context.Context, c ExternalBreachConnector) (ExternalBreachConnector, error) {
	id, err := newUUIDv4()
	if err != nil {
		return ExternalBreachConnector{}, err
	}
	now := time.Now().UTC()
	rec := ExternalBreachConnector{
		ID:            id,
		ClientID:      c.ClientID,
		ConnectorType: c.ConnectorType,
		Name:          c.Name,
		Config:        c.Config,
		Enabled:       c.Enabled,
		CreatedBy:     c.CreatedBy,
		CreatedAt:     now,
		UpdatedAt:     now,
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.clients[c.ClientID]; !ok {
		return ExternalBreachConnector{}, ErrNotFound
	}
	if m.externalBreachConnectors == nil {
		m.externalBreachConnectors = make(map[string]map[string]ExternalBreachConnector)
	}
	if m.externalBreachConnectors[c.ClientID] == nil {
		m.externalBreachConnectors[c.ClientID] = make(map[string]ExternalBreachConnector)
	}
	for _, existing := range m.externalBreachConnectors[c.ClientID] {
		if existing.ConnectorType == c.ConnectorType && strings.EqualFold(existing.Name, c.Name) {
			return ExternalBreachConnector{}, ErrConflict
		}
	}
	m.externalBreachConnectors[c.ClientID][id] = rec
	return rec, nil
}

func (m *MemStore) UpdateExternalBreachConnector(_ context.Context, c ExternalBreachConnector) (ExternalBreachConnector, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.clients[c.ClientID]; !ok {
		return ExternalBreachConnector{}, ErrNotFound
	}
	cur, ok := m.externalBreachConnectors[c.ClientID][c.ID]
	if !ok {
		return ExternalBreachConnector{}, ErrNotFound
	}
	if c.Name != "" {
		cur.Name = c.Name
	}
	if c.Config != nil {
		cur.Config = c.Config
	}
	if c.Enabled != cur.Enabled {
		cur.Enabled = c.Enabled
	}
	cur.UpdatedAt = time.Now().UTC()
	m.externalBreachConnectors[c.ClientID][c.ID] = cur
	return cur, nil
}

func (m *MemStore) DeleteExternalBreachConnector(_ context.Context, clientID, connectorID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.clients[clientID]; !ok {
		return ErrNotFound
	}
	if _, ok := m.externalBreachConnectors[clientID][connectorID]; !ok {
		return ErrNotFound
	}
	delete(m.externalBreachConnectors[clientID], connectorID)
	return nil
}

func (m *MemStore) ListExposureAlerts(_ context.Context, clientID string, includeAcknowledged bool, limit int) ([]ExposureAlert, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if _, ok := m.clients[clientID]; !ok {
		return nil, ErrNotFound
	}
	alertsMap := m.exposureAlerts[clientID]
	out := make([]ExposureAlert, 0, len(alertsMap))
	for _, a := range alertsMap {
		if !includeAcknowledged && a.Acknowledged {
			continue
		}
		out = append(out, a)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].CreatedAt.After(out[j].CreatedAt)
	})
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

func (m *MemStore) CreateExposureAlert(_ context.Context, a ExposureAlert) (ExposureAlert, error) {
	id, err := newUUIDv4()
	if err != nil {
		return ExposureAlert{}, err
	}
	now := time.Now().UTC()
	rec := ExposureAlert{
		ID:           id,
		ClientID:     a.ClientID,
		DomainID:     a.DomainID,
		AlertType:    a.AlertType,
		Severity:     a.Severity,
		Title:        a.Title,
		Detail:       a.Detail,
		Acknowledged: false,
		CreatedAt:    now,
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.clients[a.ClientID]; !ok {
		return ExposureAlert{}, ErrNotFound
	}
	if m.exposureAlerts == nil {
		m.exposureAlerts = make(map[string]map[string]ExposureAlert)
	}
	if m.exposureAlerts[a.ClientID] == nil {
		m.exposureAlerts[a.ClientID] = make(map[string]ExposureAlert)
	}
	m.exposureAlerts[a.ClientID][id] = rec
	return rec, nil
}

func (m *MemStore) AcknowledgeExposureAlert(_ context.Context, clientID, alertID, adminID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.clients[clientID]; !ok {
		return ErrNotFound
	}
	if a, ok := m.exposureAlerts[clientID][alertID]; ok {
		now := time.Now().UTC()
		a.Acknowledged = true
		a.AcknowledgedBy = adminID
		a.AcknowledgedAt = &now
		m.exposureAlerts[clientID][alertID] = a
		return nil
	}
	return ErrNotFound
}

// generateVerificationToken generates a secure random token for DNS verification.
func generateVerificationToken() (string, error) {
	// Simple token for memstore - in production use crypto/rand
	return "memstore-token-" + time.Now().UTC().Format("20060102150405"), nil
}

// Ensure MemStore implements the new Store interface methods
var _ Store = (*MemStore)(nil)
