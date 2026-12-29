// SPDX-License-Identifier: AGPL-3.0-only
package api

import (
	"context"
	"errors"
	"fmt"
	"log"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgconn"

	"github.com/ruru-security/ruru/internal/server/auth"
	"github.com/ruru-security/ruru/internal/server/exposure"
)

var (
	ErrDomainNotVerified = errors.New("domain not verified")
	ErrConnectorNotFound = errors.New("connector not found")
)

func (s *Server) registerExposureRoutes() {
	origins := s.effectiveAllowedOrigins()
	withSession := auth.RequireSessionWithOrigins(s.deps.Auth, origins)
	extractClient := func(r *http.Request) string {
		return r.PathValue("clientID")
	}
	withClient := auth.RequireClientScope(extractClient)

	// Domain management
	s.registerAuthed(http.MethodGet, "/api/v1/clients/{clientID}/domains", withSession, withClient(http.HandlerFunc(s.handleListDomains)))
	s.registerAuthed(http.MethodPost, "/api/v1/clients/{clientID}/domains", withSession, withClient(http.HandlerFunc(s.handleCreateDomain)))
	s.registerAuthed(http.MethodGet, "/api/v1/clients/{clientID}/domains/{domainID}", withSession, withClient(http.HandlerFunc(s.handleGetDomain)))
	s.registerAuthed(http.MethodPatch, "/api/v1/clients/{clientID}/domains/{domainID}", withSession, withClient(http.HandlerFunc(s.handleUpdateDomain)))
	s.registerAuthed(http.MethodDelete, "/api/v1/clients/{clientID}/domains/{domainID}", withSession, withClient(http.HandlerFunc(s.handleDeleteDomain)))
	s.registerAuthed(http.MethodPost, "/api/v1/clients/{clientID}/domains/{domainID}/verify", withSession, withClient(http.HandlerFunc(s.handleVerifyDomain)))
	s.registerAuthed(http.MethodPost, "/api/v1/clients/{clientID}/domains/{domainID}/scan", withSession, withClient(http.HandlerFunc(s.handleScanDomain)))
	// Run check now (on-demand, rate limited)
	s.registerAuthed(http.MethodPost, "/api/v1/clients/{clientID}/domains/{domainID}/check-now", withSession, withClient(http.HandlerFunc(s.handleRunExposureCheckNow)))

	// Check results
	s.registerAuthed(http.MethodGet, "/api/v1/clients/{clientID}/domains/{domainID}/checks", withSession, withClient(http.HandlerFunc(s.handleListCheckResults)))

	// Connectors
	s.registerAuthed(http.MethodGet, "/api/v1/clients/{clientID}/exposure/connectors", withSession, withClient(http.HandlerFunc(s.handleListConnectors)))
	s.registerAuthed(http.MethodPost, "/api/v1/clients/{clientID}/exposure/connectors", withSession, withClient(http.HandlerFunc(s.handleCreateConnector)))
	s.registerAuthed(http.MethodGet, "/api/v1/clients/{clientID}/exposure/connectors/{connectorID}", withSession, withClient(http.HandlerFunc(s.handleGetConnector)))
	s.registerAuthed(http.MethodPatch, "/api/v1/clients/{clientID}/exposure/connectors/{connectorID}", withSession, withClient(http.HandlerFunc(s.handleUpdateConnector)))
	s.registerAuthed(http.MethodDelete, "/api/v1/clients/{clientID}/exposure/connectors/{connectorID}", withSession, withClient(http.HandlerFunc(s.handleDeleteConnector)))
	s.registerAuthed(http.MethodPost, "/api/v1/clients/{clientID}/exposure/connectors/{connectorID}/test", withSession, withClient(http.HandlerFunc(s.handleTestConnector)))

	// Alerts
	s.registerAuthed(http.MethodGet, "/api/v1/clients/{clientID}/exposure/alerts", withSession, withClient(http.HandlerFunc(s.handleListExposureAlerts)))
	s.registerAuthed(http.MethodPost, "/api/v1/clients/{clientID}/exposure/alerts/{alertID}/acknowledge", withSession, withClient(http.HandlerFunc(s.handleAcknowledgeExposureAlert)))
}

// ClientDomain represents a verified domain (API type).
type ClientDomain struct {
	ID                 string     `json:"id"`
	ClientID           string     `json:"client_id"`
	Domain             string     `json:"domain"`
	DisplayName        string     `json:"display_name"`
	VerificationStatus string     `json:"verification_status"`
	VerificationToken  string     `json:"verification_token,omitempty"`
	VerifiedAt         *time.Time `json:"verified_at,omitempty"`
	VerifiedBy         string     `json:"verified_by,omitempty"`
	LastCheckAt        *time.Time `json:"last_check_at,omitempty"`
	NextCheckAt        *time.Time `json:"next_check_at,omitempty"`
	CheckInterval      string     `json:"check_interval"`
	CreatedBy          string     `json:"created_by,omitempty"`
	CreatedAt          time.Time  `json:"created_at"`
	UpdatedAt          time.Time  `json:"updated_at"`
}

func toAPIDomain(d exposure.ClientDomain) ClientDomain {
	return ClientDomain{
		ID:                 d.ID,
		ClientID:           d.TenantID,
		Domain:             d.Domain,
		DisplayName:        d.DisplayName,
		VerificationStatus: d.VerificationStatus,
		VerificationToken:  d.VerificationToken,
		VerifiedAt:         d.VerifiedAt,
		VerifiedBy:         d.VerifiedBy,
		LastCheckAt:        d.LastCheckAt,
		NextCheckAt:        d.NextCheckAt,
		CheckInterval:      d.CheckInterval,
		CreatedBy:          d.CreatedBy,
		CreatedAt:          d.CreatedAt,
		UpdatedAt:          d.UpdatedAt,
	}
}

func (s *Server) handleListDomains(w http.ResponseWriter, r *http.Request) {
	clientID := strings.TrimSpace(r.PathValue("clientID"))
	domains, err := s.deps.ExposureStore.ListDomains(r.Context(), clientID)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			writeError(w, http.StatusNotFound, "client not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to list domains")
		return
	}
	apiDomains := make([]ClientDomain, len(domains))
	for i, d := range domains {
		apiDomains[i] = toAPIDomain(d)
	}
	writeJSON(w, http.StatusOK, map[string]any{"domains": apiDomains})
}

func (s *Server) handleCreateDomain(w http.ResponseWriter, r *http.Request) {
	if !requireWriteRole(w, r) {
		return
	}
	var body struct {
		Domain        string `json:"domain"`
		DisplayName   string `json:"display_name"`
		CheckInterval string `json:"check_interval"`
	}
	if err := decodeJSONStrict(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid domain payload")
		return
	}
	domain := strings.TrimSpace(strings.ToLower(body.Domain))
	if domain == "" || len(domain) > 253 || !isValidDomain(domain) {
		writeError(w, http.StatusBadRequest, "invalid domain name")
		return
	}
	displayName := strings.TrimSpace(body.DisplayName)
	if len(displayName) > 128 {
		writeError(w, http.StatusBadRequest, "display name too long")
		return
	}
	checkInterval := strings.TrimSpace(body.CheckInterval)
	if checkInterval != "" && checkInterval != "daily" && checkInterval != "weekly" {
		writeError(w, http.StatusBadRequest, "check_interval must be daily or weekly")
		return
	}
	if checkInterval == "" {
		checkInterval = "daily"
	}

	clientID := strings.TrimSpace(r.PathValue("clientID"))
	_, adm, _ := auth.PrincipalFromContext(r.Context())
	created, err := s.deps.ExposureStore.CreateDomain(r.Context(), exposure.ClientDomain{
		TenantID:      clientID,
		Domain:        domain,
		DisplayName:   displayName,
		CheckInterval: checkInterval,
		CreatedBy:     adm.ID,
	})
	if err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23505" {
			writeError(w, http.StatusConflict, "domain already exists for this Client")
			return
		}
		if errors.Is(err, ErrNotFound) {
			writeError(w, http.StatusNotFound, "client not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to create domain")
		return
	}
	writeJSON(w, http.StatusCreated, toAPIDomain(created))
}

func (s *Server) handleGetDomain(w http.ResponseWriter, r *http.Request) {
	clientID := strings.TrimSpace(r.PathValue("clientID"))
	domainID := strings.TrimSpace(r.PathValue("domainID"))
	domain, err := s.deps.ExposureStore.GetDomain(r.Context(), clientID, domainID)
	if err != nil {
		if errors.Is(err, ErrNotFound) || errors.Is(err, exposure.ErrNotFound) {
			writeError(w, http.StatusNotFound, "domain not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to get domain")
		return
	}
	writeJSON(w, http.StatusOK, toAPIDomain(domain))
}

func (s *Server) handleUpdateDomain(w http.ResponseWriter, r *http.Request) {
	if !requireWriteRole(w, r) {
		return
	}
	var body struct {
		DisplayName   string `json:"display_name"`
		CheckInterval string `json:"check_interval"`
	}
	if err := decodeJSONStrict(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid domain payload")
		return
	}
	displayName := strings.TrimSpace(body.DisplayName)
	if len(displayName) > 128 {
		writeError(w, http.StatusBadRequest, "display name too long")
		return
	}
	checkInterval := strings.TrimSpace(body.CheckInterval)
	if checkInterval != "" && checkInterval != "daily" && checkInterval != "weekly" {
		writeError(w, http.StatusBadRequest, "check_interval must be daily or weekly")
		return
	}

	clientID := strings.TrimSpace(r.PathValue("clientID"))
	domainID := strings.TrimSpace(r.PathValue("domainID"))
	domain, err := s.deps.ExposureStore.GetDomain(r.Context(), clientID, domainID)
	if err != nil {
		if errors.Is(err, ErrNotFound) || errors.Is(err, exposure.ErrNotFound) {
			writeError(w, http.StatusNotFound, "domain not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to get domain")
		return
	}
	domain.DisplayName = displayName
	if checkInterval != "" {
		domain.CheckInterval = checkInterval
	}
	updated, err := s.deps.ExposureStore.UpdateDomain(r.Context(), domain)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to update domain")
		return
	}
	writeJSON(w, http.StatusOK, toAPIDomain(updated))
}

func (s *Server) handleDeleteDomain(w http.ResponseWriter, r *http.Request) {
	if !requireWriteRole(w, r) {
		return
	}
	clientID := strings.TrimSpace(r.PathValue("clientID"))
	domainID := strings.TrimSpace(r.PathValue("domainID"))
	if err := s.deps.ExposureStore.DeleteDomain(r.Context(), clientID, domainID); err != nil {
		if errors.Is(err, ErrNotFound) {
			writeError(w, http.StatusNotFound, "domain not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to delete domain")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"deleted": true, "id": domainID})
}

func (s *Server) handleVerifyDomain(w http.ResponseWriter, r *http.Request) {
	if !requireWriteRole(w, r) {
		return
	}
	clientID := strings.TrimSpace(r.PathValue("clientID"))
	domainID := strings.TrimSpace(r.PathValue("domainID"))
	domain, err := s.deps.ExposureStore.GetDomain(r.Context(), clientID, domainID)
	if err != nil {
		if errors.Is(err, ErrNotFound) || errors.Is(err, exposure.ErrNotFound) {
			writeError(w, http.StatusNotFound, "domain not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to get domain")
		return
	}

	result, err := s.deps.ExposureChecker.VerifyDomain(r.Context(), domain.Domain, domain.VerificationToken)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "verification check failed")
		return
	}

	var status string
	if result.Verified {
		status = "verified"
	} else {
		status = "failed"
	}
	_, adm, _ := auth.PrincipalFromContext(r.Context())
	updated, err := s.deps.ExposureStore.UpdateDomainVerification(r.Context(), clientID, domainID, status, adm.ID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to update domain status")
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"domain":      toAPIDomain(updated),
		"verified":    result.Verified,
		"token_found": result.TokenFound,
		"record":      result.Record,
	})
}

func (s *Server) handleScanDomain(w http.ResponseWriter, r *http.Request) {
	if !requireWriteRole(w, r) {
		return
	}
	clientID := strings.TrimSpace(r.PathValue("clientID"))
	domainID := strings.TrimSpace(r.PathValue("domainID"))
	_, adm, _ := auth.PrincipalFromContext(r.Context())
	clientCtx := WithAgentTenant(r.Context(), clientID)

	domain, err := s.deps.ExposureStore.GetDomain(r.Context(), clientID, domainID)
	if err != nil {
		if errors.Is(err, ErrNotFound) || errors.Is(err, exposure.ErrNotFound) {
			writeError(w, http.StatusNotFound, "domain not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to get domain")
		return
	}

	if domain.VerificationStatus != "verified" {
		writeError(w, http.StatusConflict, "domain must be verified before scanning")
		return
	}

	// Check rate limit: max 5 on-demand checks per client per day (across all admins)
	now := s.nowUTC()
	dayStart := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.UTC)

	// Count recent on-demand checks by checking audit log for this client
	auditEntries, err := s.deps.Store.ListAudit(clientCtx, AuditQuery{ClientID: clientID, Limit: 1000})
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to check rate limit")
		return
	}

	onDemandCount := 0
	for _, entry := range auditEntries {
		if entry.Action == "exposure_check.on_demand" && entry.At.After(dayStart) {
			onDemandCount++
		}
	}

	if onDemandCount >= 5 {
		writeError(w, http.StatusTooManyRequests, "rate limit exceeded: maximum 5 on-demand checks per client per day")
		return
	}

	connectors, _ := s.deps.ExposureStore.ListConnectors(clientCtx, clientID)
	results, alerts, err := s.deps.ExposureChecker.RunChecks(clientCtx, clientID, domain, connectors)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "scan failed: "+err.Error())
		return
	}

	// Audit log
	_ = s.deps.Store.AppendAudit(clientCtx, AuditEntry{
		ClientID: clientID,
		Actor:    adm.Email,
		Action:   "exposure_check.on_demand",
		Target:   domainID,
		Details: map[string]string{
			"domain":           domain.Domain,
			"checks_run":       fmt.Sprintf("%d", len(results)),
			"alerts_generated": fmt.Sprintf("%d", len(alerts)),
		},
		At: time.Now().UTC(),
	})

	apiResults := make([]DomainCheckResult, len(results))
	for i, res := range results {
		apiResults[i] = toAPIDomainCheckResult(res)
	}
	apiAlerts := make([]ExposureAlert, len(alerts))
	for i, a := range alerts {
		apiAlerts[i] = toAPIExposureAlert(a)
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"results": apiResults,
		"alerts":  apiAlerts,
	})
}

func (s *Server) handleListCheckResults(w http.ResponseWriter, r *http.Request) {
	clientID := strings.TrimSpace(r.PathValue("clientID"))
	domainID := strings.TrimSpace(r.PathValue("domainID"))
	results, err := s.deps.ExposureStore.ListCheckResults(r.Context(), clientID, domainID)
	if err != nil {
		if errors.Is(err, ErrNotFound) || errors.Is(err, exposure.ErrNotFound) {
			writeError(w, http.StatusNotFound, "domain not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to list check results")
		return
	}
	apiResults := make([]DomainCheckResult, len(results))
	for i, res := range results {
		apiResults[i] = toAPIDomainCheckResult(res)
	}
	writeJSON(w, http.StatusOK, map[string]any{"checks": apiResults})
}

// DomainCheckResult represents a check result (API type).
type DomainCheckResult struct {
	ID           string         `json:"id"`
	ClientID     string         `json:"client_id"`
	DomainID     string         `json:"domain_id"`
	CheckType    string         `json:"check_type"`
	Status       string         `json:"status"`
	Summary      map[string]any `json:"summary"`
	Detail       map[string]any `json:"detail,omitempty"`
	ErrorMessage string         `json:"error_message,omitempty"`
	StartedAt    time.Time      `json:"started_at"`
	CompletedAt  *time.Time     `json:"completed_at,omitempty"`
	CacheUntil   *time.Time     `json:"cache_until,omitempty"`
	CreatedAt    time.Time      `json:"created_at"`
}

func toAPIDomainCheckResult(r exposure.DomainCheckResult) DomainCheckResult {
	return DomainCheckResult{
		ID:           r.ID,
		ClientID:     r.TenantID,
		DomainID:     r.DomainID,
		CheckType:    string(r.CheckType),
		Status:       string(r.Status),
		Summary:      r.Summary,
		Detail:       r.Detail,
		ErrorMessage: r.ErrorMessage,
		StartedAt:    r.StartedAt,
		CompletedAt:  r.CompletedAt,
		CacheUntil:   r.CacheUntil,
		CreatedAt:    r.CreatedAt,
	}
}

// ExternalBreachConnector represents a breach connector (API type).
type ExternalBreachConnector struct {
	ID            string         `json:"id"`
	ClientID      string         `json:"client_id"`
	ConnectorType string         `json:"connector_type"`
	Name          string         `json:"name"`
	Config        map[string]any `json:"config"`
	Enabled       bool           `json:"enabled"`
	LastUsedAt    *time.Time     `json:"last_used_at,omitempty"`
	LastError     string         `json:"last_error,omitempty"`
	CreatedBy     string         `json:"created_by,omitempty"`
	CreatedAt     time.Time      `json:"created_at"`
	UpdatedAt     time.Time      `json:"updated_at"`
	HasAPIKey     bool           `json:"has_api_key"`
	APIKeyLast4   string         `json:"api_key_last4,omitempty"`

	// Internal fields for database storage (not exposed in API)
	APIKeyEncrypted []byte `json:"-"`
	APIKeyHMAC      []byte `json:"-"`
}

func toAPIConnector(c exposure.ExternalBreachConnector, hasKey bool, last4 string) ExternalBreachConnector {
	return ExternalBreachConnector{
		ID:              c.ID,
		ClientID:        c.TenantID,
		ConnectorType:   c.ConnectorType,
		Name:            c.Name,
		Config:          c.Config,
		Enabled:         c.Enabled,
		LastUsedAt:      c.LastUsedAt,
		LastError:       c.LastError,
		CreatedBy:       c.CreatedBy,
		CreatedAt:       c.CreatedAt,
		UpdatedAt:       c.UpdatedAt,
		HasAPIKey:       hasKey,
		APIKeyLast4:     last4,
		APIKeyEncrypted: c.APIKeyEncrypted,
		APIKeyHMAC:      c.APIKeyHMAC,
	}
}

func (s *Server) handleListConnectors(w http.ResponseWriter, r *http.Request) {
	clientID := strings.TrimSpace(r.PathValue("clientID"))
	connectors, err := s.deps.ExposureStore.ListConnectors(r.Context(), clientID)
	if err != nil {
		if errors.Is(err, ErrNotFound) || errors.Is(err, exposure.ErrNotFound) {
			writeError(w, http.StatusNotFound, "client not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to list connectors")
		return
	}
	pgStore, ok := s.deps.Store.(*PgStore)
	apiConnectors := make([]ExternalBreachConnector, len(connectors))
	for i, c := range connectors {
		hasKey := len(c.APIKeyEncrypted) > 0
		last4 := ""
		if hasKey && ok && pgStore.OpenExposure != nil {
			plain, err := pgStore.OpenExposure(clientID, clientID, c.ConnectorType, c.APIKeyEncrypted)
			if err == nil && len(plain) >= 4 {
				last4 = string(plain[len(plain)-4:])
			} else if err != nil {
				slog.Warn("legacy or invalid exposure API key format", "tenant", clientID, "provider", c.ConnectorType, "connector", c.ID)
				hasKey = false
			}
		}
		apiConnectors[i] = toAPIConnector(c, hasKey, last4)
	}
	writeJSON(w, http.StatusOK, map[string]any{"connectors": apiConnectors})
}

func (s *Server) handleCreateConnector(w http.ResponseWriter, r *http.Request) {
	if !requireWriteRole(w, r) {
		return
	}
	var body struct {
		ConnectorType string                  `json:"connector_type"`
		Name          string                  `json:"name"`
		APIKey        string                  `json:"api_key"`
		Config        map[string]any          `json:"config"`
		StepUp        *auth.ActionStepUpProof `json:"stepup,omitempty"`
	}
	if err := decodeJSONStrict(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid connector payload")
		return
	}
	connectorType := strings.TrimSpace(body.ConnectorType)
	if connectorType != "hibp" && connectorType != "hudsonrock" {
		writeError(w, http.StatusBadRequest, "connector_type must be 'hibp' or 'hudsonrock'")
		return
	}
	name := strings.TrimSpace(body.Name)
	if name == "" || len(name) > 64 {
		writeError(w, http.StatusBadRequest, "invalid connector name")
		return
	}
	apiKey := strings.TrimSpace(body.APIKey)
	if apiKey == "" {
		writeError(w, http.StatusBadRequest, "api_key is required")
		return
	}

	clientID := strings.TrimSpace(r.PathValue("clientID"))
	target := stepUpExposureConnectorCreateV1{
		ClientID:      clientID,
		ConnectorType: connectorType,
		Name:          name,
	}
	if !s.requireActionStepUp(w, r, StepUpActionExposureConnectorCreate, target, body.StepUp) {
		return
	}

	pgStore, ok := s.deps.Store.(*PgStore)
	if !ok || pgStore.SealExposure == nil {
		writeError(w, http.StatusInternalServerError, "encryption not configured")
		return
	}
	encrypted, err := pgStore.SealExposure(clientID, clientID, connectorType, []byte(apiKey))
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to encrypt API key")
		return
	}

	_, adm, _ := auth.PrincipalFromContext(r.Context())
	connector, err := s.deps.ExposureStore.CreateConnector(r.Context(), exposure.ExternalBreachConnector{
		TenantID:        clientID,
		ConnectorType:   connectorType,
		Name:            name,
		APIKeyEncrypted: encrypted,
		APIKeyHMAC:      nil, // HMAC no longer used; masterkey.Seal provides authenticated encryption
		Config:          body.Config,
		Enabled:         true,
		CreatedBy:       adm.ID,
	})
	if err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23505" {
			writeError(w, http.StatusConflict, "connector with this name already exists")
			return
		}
		if errors.Is(err, ErrNotFound) {
			writeError(w, http.StatusNotFound, "client not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to create connector")
		return
	}
	writeJSON(w, http.StatusCreated, toAPIConnector(connector, true, apiKey[max(0, len(apiKey)-4):]))
}

func (s *Server) handleGetConnector(w http.ResponseWriter, r *http.Request) {
	clientID := strings.TrimSpace(r.PathValue("clientID"))
	connectorID := strings.TrimSpace(r.PathValue("connectorID"))
	connector, err := s.deps.ExposureStore.GetConnector(r.Context(), clientID, connectorID)
	if err != nil {
		if errors.Is(err, ErrNotFound) || errors.Is(err, exposure.ErrNotFound) {
			writeError(w, http.StatusNotFound, "connector not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to get connector")
		return
	}
	pgStore, ok := s.deps.Store.(*PgStore)
	hasKey := len(connector.APIKeyEncrypted) > 0
	last4 := ""
	if hasKey && ok && pgStore.OpenExposure != nil {
		plain, err := pgStore.OpenExposure(clientID, clientID, connector.ConnectorType, connector.APIKeyEncrypted)
		if err == nil && len(plain) >= 4 {
			last4 = string(plain[len(plain)-4:])
		} else if err != nil {
			slog.Warn("legacy or invalid exposure API key format", "tenant", clientID, "provider", connector.ConnectorType, "connector", connectorID)
			hasKey = false
		}
	}
	writeJSON(w, http.StatusOK, toAPIConnector(connector, hasKey, last4))
}

func (s *Server) handleUpdateConnector(w http.ResponseWriter, r *http.Request) {
	if !requireWriteRole(w, r) {
		return
	}
	var body struct {
		Name    string                  `json:"name"`
		APIKey  string                  `json:"api_key"`
		Config  map[string]any          `json:"config"`
		Enabled *bool                   `json:"enabled"`
		StepUp  *auth.ActionStepUpProof `json:"stepup,omitempty"`
	}
	if err := decodeJSONStrict(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid connector payload")
		return
	}

	clientID := strings.TrimSpace(r.PathValue("clientID"))
	connectorID := strings.TrimSpace(r.PathValue("connectorID"))
	connector, err := s.deps.ExposureStore.GetConnector(r.Context(), clientID, connectorID)
	if err != nil {
		if errors.Is(err, ErrNotFound) || errors.Is(err, exposure.ErrNotFound) {
			writeError(w, http.StatusNotFound, "connector not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to get connector")
		return
	}

	pgStore, ok := s.deps.Store.(*PgStore)
	if !ok || pgStore.SealExposure == nil {
		writeError(w, http.StatusInternalServerError, "encryption not configured")
		return
	}

	hasAPIKeyChange := body.APIKey != ""
	target := stepUpExposureConnectorUpdateV1{
		ClientID:      clientID,
		ConnectorID:   connectorID,
		ConnectorType: connector.ConnectorType,
		HasAPIKey:     hasAPIKeyChange,
	}
	if !s.requireActionStepUp(w, r, StepUpActionExposureConnectorUpdate, target, body.StepUp) {
		return
	}

	if body.Name != "" {
		name := strings.TrimSpace(body.Name)
		if len(name) > 64 {
			writeError(w, http.StatusBadRequest, "connector name too long")
			return
		}
		connector.Name = name
	}
	var last4 string
	if hasAPIKeyChange {
		apiKey := strings.TrimSpace(body.APIKey)
		encrypted, err := pgStore.SealExposure(clientID, clientID, connector.ConnectorType, []byte(apiKey))
		if err != nil {
			writeError(w, http.StatusInternalServerError, "failed to encrypt API key")
			return
		}
		connector.APIKeyEncrypted = encrypted
		connector.APIKeyHMAC = nil
		last4 = apiKey[max(0, len(apiKey)-4):]
	}
	if body.Config != nil {
		connector.Config = body.Config
	}
	if body.Enabled != nil {
		connector.Enabled = *body.Enabled
	}

	updated, err := s.deps.ExposureStore.UpdateConnector(r.Context(), connector)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to update connector")
		return
	}
	hasKey := len(updated.APIKeyEncrypted) > 0
	if last4 == "" && hasKey && ok && pgStore.OpenExposure != nil {
		plain, err := pgStore.OpenExposure(clientID, clientID, updated.ConnectorType, updated.APIKeyEncrypted)
		if err == nil && len(plain) >= 4 {
			last4 = string(plain[len(plain)-4:])
		} else if err != nil {
			slog.Warn("legacy or invalid exposure API key format", "tenant", clientID, "provider", updated.ConnectorType, "connector", connectorID)
			hasKey = false
		}
	}
	writeJSON(w, http.StatusOK, toAPIConnector(updated, hasKey, last4))
}

func (s *Server) handleDeleteConnector(w http.ResponseWriter, r *http.Request) {
	if !requireWriteRole(w, r) {
		return
	}
	var body struct {
		StepUp *auth.ActionStepUpProof `json:"stepup,omitempty"`
	}
	if err := decodeJSONStrict(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid delete payload")
		return
	}

	clientID := strings.TrimSpace(r.PathValue("clientID"))
	connectorID := strings.TrimSpace(r.PathValue("connectorID"))

	target := stepUpExposureConnectorDeleteV1{
		ClientID:    clientID,
		ConnectorID: connectorID,
	}
	if !s.requireActionStepUp(w, r, StepUpActionExposureConnectorDelete, target, body.StepUp) {
		return
	}

	if err := s.deps.ExposureStore.DeleteConnector(r.Context(), clientID, connectorID); err != nil {
		if errors.Is(err, ErrNotFound) || errors.Is(err, exposure.ErrNotFound) {
			writeError(w, http.StatusNotFound, "connector not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to delete connector")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"deleted": true, "id": connectorID})
}

func (s *Server) handleTestConnector(w http.ResponseWriter, r *http.Request) {
	if !requireWriteRole(w, r) {
		return
	}
	clientID := strings.TrimSpace(r.PathValue("clientID"))
	connectorID := strings.TrimSpace(r.PathValue("connectorID"))
	connector, err := s.deps.ExposureStore.GetConnector(r.Context(), clientID, connectorID)
	if err != nil {
		if errors.Is(err, ErrNotFound) || errors.Is(err, exposure.ErrNotFound) {
			writeError(w, http.StatusNotFound, "connector not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to get connector")
		return
	}

	pgStore, ok := s.deps.Store.(*PgStore)
	if !ok || pgStore.OpenExposure == nil {
		writeError(w, http.StatusInternalServerError, "decryption not configured")
		return
	}
	plain, err := pgStore.OpenExposure(clientID, clientID, connector.ConnectorType, connector.APIKeyEncrypted)
	if err != nil {
		slog.Warn("legacy or invalid exposure API key format", "tenant", clientID, "provider", connector.ConnectorType, "connector", connectorID)
		writeError(w, http.StatusInternalServerError, "API key not available or invalid format")
		return
	}
	apiKey := string(plain)

	var testResult map[string]any

	switch connector.ConnectorType {
	case "hibp":
		// Test with a known domain
		client := exposure.NewHIBPClient(s.deps.ExposureHTTPClient, apiKey, "")
		breaches, err := client.SearchDomainBreaches(r.Context(), "example.com")
		if err != nil {
			testResult = map[string]any{"success": false, "error": err.Error()}
		} else {
			testResult = map[string]any{"success": true, "breach_count": len(breaches)}
		}
	case "hudsonrock":
		client := exposure.NewHudsonRockClient(s.deps.ExposureHTTPClient, apiKey, "", "")
		breaches, err := client.SearchDomainInfostealers(r.Context(), "example.com")
		if err != nil {
			testResult = map[string]any{"success": false, "error": err.Error()}
		} else {
			testResult = map[string]any{"success": true, "breach_count": len(breaches)}
		}
	default:
		testResult = map[string]any{"success": false, "error": "unknown connector type"}
	}

	writeJSON(w, http.StatusOK, testResult)
}

// ExposureAlert represents an exposure alert (API type).
type ExposureAlert struct {
	ID             string         `json:"id"`
	ClientID       string         `json:"client_id"`
	DomainID       string         `json:"domain_id"`
	AlertType      string         `json:"alert_type"`
	Severity       string         `json:"severity"`
	Title          string         `json:"title"`
	Detail         map[string]any `json:"detail"`
	Acknowledged   bool           `json:"acknowledged"`
	AcknowledgedBy string         `json:"acknowledged_by,omitempty"`
	AcknowledgedAt *time.Time     `json:"acknowledged_at,omitempty"`
	CreatedAt      time.Time      `json:"created_at"`
}

func toAPIExposureAlert(a exposure.ExposureAlert) ExposureAlert {
	return ExposureAlert{
		ID:             a.ID,
		ClientID:       a.TenantID,
		DomainID:       a.DomainID,
		AlertType:      a.AlertType,
		Severity:       a.Severity,
		Title:          a.Title,
		Detail:         a.Detail,
		Acknowledged:   a.Acknowledged,
		AcknowledgedBy: a.AcknowledgedBy,
		AcknowledgedAt: a.AcknowledgedAt,
		CreatedAt:      a.CreatedAt,
	}
}

func (s *Server) handleListExposureAlerts(w http.ResponseWriter, r *http.Request) {
	clientID := strings.TrimSpace(r.PathValue("clientID"))
	includeAck := r.URL.Query().Get("include_acknowledged") == "true"
	limit := 100
	if v := r.URL.Query().Get("limit"); v != "" {
		// parse limit
	}

	alerts, err := s.deps.ExposureStore.ListAlerts(r.Context(), clientID, includeAck, limit)
	if err != nil {
		if errors.Is(err, ErrNotFound) || errors.Is(err, exposure.ErrNotFound) {
			writeError(w, http.StatusNotFound, "client not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to list alerts")
		return
	}
	apiAlerts := make([]ExposureAlert, len(alerts))
	for i, a := range alerts {
		apiAlerts[i] = toAPIExposureAlert(a)
	}
	writeJSON(w, http.StatusOK, map[string]any{"alerts": apiAlerts})
}

func (s *Server) handleAcknowledgeExposureAlert(w http.ResponseWriter, r *http.Request) {
	if !requireWriteRole(w, r) {
		return
	}
	clientID := strings.TrimSpace(r.PathValue("clientID"))
	alertID := strings.TrimSpace(r.PathValue("alertID"))
	_, adm, _ := auth.PrincipalFromContext(r.Context())
	if err := s.deps.ExposureStore.AcknowledgeAlert(r.Context(), clientID, alertID, adm.ID); err != nil {
		if errors.Is(err, ErrNotFound) || errors.Is(err, exposure.ErrNotFound) {
			writeError(w, http.StatusNotFound, "alert not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to acknowledge alert")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"acknowledged": true, "id": alertID})
}

// Scheduled exposure check runner ---------------------------------------------

// RunScheduledExposureChecks runs exposure checks for domains that are due.
// This should be called periodically (e.g., via cron or a background worker).
func (s *Server) RunScheduledExposureChecks(ctx context.Context) error {
	if s.deps.ExposureStore == nil || s.deps.ExposureChecker == nil {
		return nil // exposure not configured
	}

	now := s.nowUTC()

	// Get all clients (MSP scope)
	clients, err := s.deps.Store.ListClients(auth.WithPrincipal(ctx, &auth.Session{ID: "system-scheduler"}, &auth.Admin{ID: "system-scheduler", Role: auth.RoleOwner}))
	if err != nil {
		return fmt.Errorf("list clients: %w", err)
	}

	for _, client := range clients {
		clientCtx := WithAgentTenant(ctx, client.ID)

		domains, err := s.deps.ExposureStore.ListDomains(clientCtx, client.ID)
		if err != nil {
			log.Printf("failed to list domains for client %s: %v", client.ID, err)
			continue
		}

		connectors, _ := s.deps.ExposureStore.ListConnectors(clientCtx, client.ID)

		for _, domain := range domains {
			// Only check verified domains
			if domain.VerificationStatus != "verified" {
				continue
			}

			// Check if it's time to run
			if domain.NextCheckAt != nil && now.Before(*domain.NextCheckAt) {
				continue
			}

			// Run checks
			results, alerts, err := s.deps.ExposureChecker.RunChecks(clientCtx, client.ID, domain, connectors)
			if err != nil {
				log.Printf("exposure check failed for domain %s (client %s): %v", domain.Domain, client.ID, err)
				continue
			}

			_ = results
			_ = alerts
		}
	}

	return nil
}

// handleRunExposureCheckNow runs an on-demand exposure check for a domain.
// Rate limited to 5 per Client per day. Requires Owner or MSP Admin role.
func (s *Server) handleRunExposureCheckNow(w http.ResponseWriter, r *http.Request) {
	if !requireWriteRole(w, r) {
		return
	}
	if s.deps.ExposureStore == nil || s.deps.ExposureChecker == nil {
		writeError(w, http.StatusServiceUnavailable, "exposure monitoring not configured")
		return
	}

	clientID := strings.TrimSpace(r.PathValue("clientID"))
	domainID := strings.TrimSpace(r.PathValue("domainID"))
	_, adm, _ := auth.PrincipalFromContext(r.Context())
	clientCtx := WithAgentTenant(r.Context(), clientID)

	domain, err := s.deps.ExposureStore.GetDomain(clientCtx, clientID, domainID)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			writeError(w, http.StatusNotFound, "domain not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to get domain")
		return
	}

	if domain.VerificationStatus != "verified" {
		writeError(w, http.StatusConflict, "domain must be verified before scanning")
		return
	}

	// Check rate limit: max 5 on-demand checks per client per day (across all admins)
	now := s.nowUTC()
	dayStart := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.UTC)

	// Count recent on-demand checks by checking audit log for this client
	auditEntries, err := s.deps.Store.ListAudit(clientCtx, AuditQuery{ClientID: clientID, Limit: 1000})
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to check rate limit")
		return
	}

	onDemandCount := 0
	for _, entry := range auditEntries {
		if entry.Action == "exposure_check.on_demand" && entry.At.After(dayStart) {
			onDemandCount++
		}
	}

	if onDemandCount >= 5 {
		writeError(w, http.StatusTooManyRequests, "rate limit exceeded: maximum 5 on-demand checks per client per day")
		return
	}

	connectors, _ := s.deps.ExposureStore.ListConnectors(clientCtx, clientID)
	results, alerts, err := s.deps.ExposureChecker.RunChecks(clientCtx, clientID, domain, connectors)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "scan failed: "+err.Error())
		return
	}

	// Audit log
	_ = s.deps.Store.AppendAudit(clientCtx, AuditEntry{
		ClientID: clientID,
		Actor:    adm.Email,
		Action:   "exposure_check.on_demand",
		Target:   domainID,
		Details: map[string]string{
			"domain":           domain.Domain,
			"checks_run":       fmt.Sprintf("%d", len(results)),
			"alerts_generated": fmt.Sprintf("%d", len(alerts)),
		},
		At: time.Now().UTC(),
	})

	apiResults := make([]DomainCheckResult, len(results))
	for i, res := range results {
		apiResults[i] = toAPIDomainCheckResult(res)
	}
	apiAlerts := make([]ExposureAlert, len(alerts))
	for i, a := range alerts {
		apiAlerts[i] = toAPIExposureAlert(a)
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"results": apiResults,
		"alerts":  apiAlerts,
	})
}
