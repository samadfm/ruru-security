// SPDX-License-Identifier: AGPL-3.0-only
package api

import (
	"context"
	"encoding/json"
	"log"
	"net"
	"net/http"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"

	"github.com/ruru-security/ruru/internal/server/auth"
)

// AuditEntry is 1 row of the hash chained, append only audit_log.
// ClientID is empty for installation level (MSP wide) events.
type AuditEntry struct {
	ID       int64             `json:"id"`
	ClientID string            `json:"client_id,omitempty"`
	Actor    string            `json:"actor"`
	Action   string            `json:"action"`
	Target   string            `json:"target,omitempty"`
	Details  map[string]string `json:"details,omitempty"`
	At       time.Time         `json:"at"`
}

// AuditQuery narrows ListAudit. ClientID empty means every row the caller may see.
type AuditQuery struct {
	ClientID string
	Limit    int
	BeforeID int64
}

// AuditListResponse is returned by the audit list APIs.
type AuditListResponse struct {
	Items      []AuditEntry `json:"items"`
	NextBefore int64        `json:"next_before,omitempty"`
}

const (
	auditMaxField   = 256
	auditMaxDetails = 12
	auditDefaultLim = 100
	auditMaxLimit   = 500
)

// secretDetailKeys are never written to the audit log, whatever a caller passes.
var secretDetailKeys = []string{"password", "secret", "token", "totp", "code", "recovery", "cookie", "authorization", "key", "pepper", "csrf"}

// sanitizeAuditText strips control, bidi and zero width characters, trims and caps length.
func sanitizeAuditText(s string, max int) string {
	if !utf8.ValidString(s) {
		s = strings.ToValidUTF8(s, "")
	}
	var b strings.Builder
	n := 0
	for _, r := range s {
		if n >= max {
			break
		}
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			continue
		}
		b.WriteRune(r)
		n++
	}
	return strings.TrimSpace(b.String())
}

func isSecretDetailKey(k string) bool {
	lk := strings.ToLower(k)
	for _, s := range secretDetailKeys {
		if strings.Contains(lk, s) {
			return true
		}
	}
	return false
}

// normalizeAuditEntry applies every write side rule in 1 place.
func normalizeAuditEntry(e AuditEntry) AuditEntry {
	e.Actor = sanitizeAuditText(e.Actor, auditMaxField)
	if e.Actor == "" {
		e.Actor = "anonymous"
	}
	e.Action = sanitizeAuditText(e.Action, auditMaxField)
	e.Target = sanitizeAuditText(e.Target, auditMaxField)
	if !isUUIDLiteral(e.ClientID) {
		e.ClientID = ""
	}
	clean := map[string]string{}
	for k, v := range e.Details {
		if len(clean) >= auditMaxDetails {
			break
		}
		k = sanitizeAuditText(k, 64)
		if k == "" || isSecretDetailKey(k) {
			continue
		}
		clean[k] = sanitizeAuditText(v, auditMaxField)
	}
	e.Details = clean
	return e
}

// AppendAudit writes 1 audit row. Client rows are written inside that tenant's
// RLS context; installation rows carry a NULL tenant_id.
func (s *PgStore) AppendAudit(ctx context.Context, e AuditEntry) error {
	e = normalizeAuditEntry(e)
	details, err := json.Marshal(e.Details)
	if err != nil {
		return err
	}
	insert := func(tx pgx.Tx) error {
		var tenant any
		if e.ClientID != "" {
			tenant = e.ClientID
		}
		_, err := tx.Exec(ctx, `INSERT INTO audit_log (tenant_id, actor, action, target, details)
			VALUES ($1::uuid, $2, $3, NULLIF($4, ''), $5::jsonb)`, tenant, e.Actor, e.Action, e.Target, string(details))
		return err
	}
	if e.ClientID != "" {
		return s.DB.InTenants(ctx, []string{e.ClientID}, false, insert)
	}
	return s.DB.InInstallation(ctx, false, false, insert)
}

// ListAudit returns newest first the rows the signed in admin may see. MSP scope
// admins also see installation level rows; Client admins only their Clients.
func (s *PgStore) ListAudit(ctx context.Context, q AuditQuery) ([]AuditEntry, error) {
	limit := q.Limit
	if limit <= 0 {
		limit = auditDefaultLim
	}
	if limit > auditMaxLimit {
		limit = auditMaxLimit
	}
	out := []AuditEntry{}
	queryRows := func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT id, COALESCE(tenant_id::text, ''), actor, action, COALESCE(target, ''), details, at
			FROM audit_log
			WHERE ($1::bigint = 0 OR id < $1) AND ($2::text = '' OR tenant_id::text = $2)
			ORDER BY id DESC LIMIT $3`, q.BeforeID, q.ClientID, limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var e AuditEntry
			var raw []byte
			if err := rows.Scan(&e.ID, &e.ClientID, &e.Actor, &e.Action, &e.Target, &raw, &e.At); err != nil {
				return err
			}
			_ = json.Unmarshal(raw, &e.Details)
			out = append(out, e)
		}
		return rows.Err()
	}
	if q.ClientID != "" {
		tenants, _, err := s.scope(ctx, q.ClientID)
		if err != nil {
			return nil, err
		}
		if err := s.DB.InTenants(ctx, tenants, false, queryRows); err != nil {
			return nil, err
		}
		return out, nil
	}
	if s.Resolve == nil {
		return nil, ErrNoScope
	}
	tenants, all, err := s.Resolve(ctx)
	if err != nil {
		return nil, err
	}
	if all {
		err = s.DB.InInstallation(ctx, true, false, func(tx pgx.Tx) error {
			rows, err := tx.Query(ctx, "SELECT t::text FROM ruru_all_tenant_ids() AS t")
			if err != nil {
				return err
			}
			allTenants, err := pgx.CollectRows(rows, pgx.RowTo[string])
			if err != nil {
				return err
			}
			if len(allTenants) > 0 {
				if _, err := tx.Exec(ctx, "SELECT set_config('ruru.tenant_ids', $1, true)", strings.Join(allTenants, ",")); err != nil {
					return err
				}
			}
			return queryRows(tx)
		})
		return out, err
	}
	if len(tenants) == 0 {
		return out, nil
	}
	err = s.DB.InTenants(ctx, tenants, false, queryRows)
	return out, err
}

// AppendAudit on the in memory store (development and tests only).
func (m *MemStore) AppendAudit(_ context.Context, e AuditEntry) error {
	e = normalizeAuditEntry(e)
	m.mu.Lock()
	defer m.mu.Unlock()
	m.auditSeq++
	e.ID = m.auditSeq
	e.At = time.Now().UTC()
	m.audit = append(m.audit, e)
	return nil
}

// ListAudit on the in memory store. Scope checks happen in the HTTP handlers.
func (m *MemStore) ListAudit(_ context.Context, q AuditQuery) ([]AuditEntry, error) {
	limit := q.Limit
	if limit <= 0 || limit > auditMaxLimit {
		limit = auditDefaultLim
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := []AuditEntry{}
	for i := len(m.audit) - 1; i >= 0 && len(out) < limit; i-- {
		e := m.audit[i]
		if q.BeforeID > 0 && e.ID >= q.BeforeID {
			continue
		}
		if q.ClientID != "" && e.ClientID != q.ClientID {
			continue
		}
		out = append(out, e)
	}
	return out, nil
}

// AuthAuditSink connects auth.Service audit events to the audit log. Sign in
// events have no Client context yet, so they are installation level rows.
type AuthAuditSink struct {
	Store Store
}

// RecordAuthEvent implements auth.AuditSink. Failures are logged, never fatal,
// so a database hiccup cannot lock admins out.
func (a AuthAuditSink) RecordAuthEvent(ctx context.Context, ev auth.AuditEvent) {
	if a.Store == nil {
		return
	}
	actor := ev.ActorID
	if actor == "" {
		actor = "anonymous"
	}
	e := AuditEntry{
		Actor:  actor,
		Action: ev.Action,
		Target: ev.TargetID,
		Details: map[string]string{
			"outcome":   ev.Outcome,
			"email":     ev.Email,
			"source_ip": ev.SourceIP,
			"detail":    ev.Detail,
		},
	}
	wctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
	defer cancel()
	if err := a.Store.AppendAudit(wctx, e); err != nil {
		log.Printf("audit: failed to record auth event %s: %v", sanitizeAuditText(ev.Action, 64), err)
	}
}

// statusRecorder captures the response status for the audit middleware.
type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (r *statusRecorder) WriteHeader(code int) {
	if r.status == 0 {
		r.status = code
	}
	r.ResponseWriter.WriteHeader(code)
}

func (r *statusRecorder) Write(b []byte) (int, error) {
	if r.status == 0 {
		r.status = http.StatusOK
	}
	return r.ResponseWriter.Write(b)
}

// withAudit records every authenticated state changing request: who, which
// route, which target path and the result. Request and response bodies are
// never recorded, so secrets in payloads cannot reach the log. The Client is
// taken from the route only when the request succeeded, because only then has
// RequireClientScope confirmed the admin may act in that Client.
func (s *Server) withAudit(method, pattern string, next http.Handler) http.Handler {
	if method == http.MethodGet || method == http.MethodHead || method == http.MethodOptions {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rec := &statusRecorder{ResponseWriter: w}
		next.ServeHTTP(rec, r)
		if s.deps.Store == nil {
			return
		}
		status := rec.status
		if status == 0 {
			status = http.StatusOK
		}
		actor := "anonymous"
		if _, admin, ok := auth.PrincipalFromContext(r.Context()); ok && admin != nil {
			actor = admin.ID
		}
		outcome := "success"
		if status >= 400 {
			outcome = "failure"
		}
		e := AuditEntry{
			Actor:  actor,
			Action: "api." + method + " " + pattern,
			Target: auditTarget(pattern, r),
			Details: map[string]string{
				"outcome":   outcome,
				"status":    strconv.Itoa(status),
				"source_ip": s.clientIPForAudit(r),
			},
		}
		if status < 400 {
			e.ClientID = r.PathValue("clientID")
		} else if !s.auditFailures.allow(actor, time.Now()) {
			return
		}
		ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 3*time.Second)
		defer cancel()
		if err := s.deps.Store.AppendAudit(ctx, e); err != nil {
			log.Printf("audit: failed to record %s %s: %v", method, pattern, err)
		}
	})
}

// safePathValue matches the identifiers our routes use (UUIDs, short slugs).
var safePathValue = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,64}$`)

// auditTarget rebuilds the request path from the route pattern, keeping only
// path values that look like identifiers. Anything else is redacted, so a
// secret pasted into a URL can never reach the audit log.
func auditTarget(pattern string, r *http.Request) string {
	parts := strings.Split(pattern, "/")
	for i, p := range parts {
		if strings.HasPrefix(p, "{") && strings.HasSuffix(p, "}") {
			name := strings.TrimSuffix(strings.TrimPrefix(p, "{"), "}")
			name = strings.TrimSuffix(name, "...")
			v := r.PathValue(name)
			if isUUIDLiteral(v) || (safePathValue.MatchString(v) && len(v) <= 40) {
				parts[i] = v
			} else {
				parts[i] = "[redacted]"
			}
		}
	}
	return strings.Join(parts, "/")
}

// failureLimiter bounds how many failed request rows 1 actor can write per
// minute, so a malicious admin cannot flood the MSP audit feed with 403s.
type failureLimiter struct {
	mu      sync.Mutex
	window  time.Time
	counts  map[string]int
	perMin  int
	maxKeys int
}

func (f *failureLimiter) allow(actor string, now time.Time) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.perMin == 0 {
		f.perMin = 30
		f.maxKeys = 10000
	}
	w := now.Truncate(time.Minute)
	if !w.Equal(f.window) || f.counts == nil || len(f.counts) > f.maxKeys {
		f.window = w
		f.counts = map[string]int{}
	}
	f.counts[actor]++
	return f.counts[actor] <= f.perMin
}

// clientIPForAudit returns the effective client IP for audit rows and rate
// limiting, honouring X-Forwarded-For right-to-left strictly when r.RemoteAddr
// is inside s.deps.TrustedProxies (RURU_TRUSTED_PROXIES).
func (s *Server) clientIPForAudit(r *http.Request) string {
	host := strings.TrimSpace(r.RemoteAddr)
	if h, _, err := net.SplitHostPort(host); err == nil && h != "" {
		host = h
	} else if i := strings.LastIndex(host, ":"); i > 0 && !strings.Contains(host[i:], "]") {
		host = host[:i]
	}
	host = strings.Trim(host, "[]")
	peer, err := netip.ParseAddr(host)
	if err != nil {
		return host
	}
	peer = peer.Unmap()
	if !ipInTrustedPrefixes(peer, s.deps.TrustedProxies) {
		return peer.String()
	}
	xff := strings.TrimSpace(r.Header.Get("X-Forwarded-For"))
	if xff == "" {
		return peer.String()
	}
	hops := strings.Split(xff, ",")
	for i := len(hops) - 1; i >= 0; i-- {
		hop := strings.TrimSpace(hops[i])
		if hop == "" {
			return peer.String()
		}
		ip, parseErr := netip.ParseAddr(hop)
		if parseErr != nil {
			return peer.String()
		}
		ip = ip.Unmap()
		if !ipInTrustedPrefixes(ip, s.deps.TrustedProxies) {
			return ip.String()
		}
	}
	return peer.String()
}

func ipInTrustedPrefixes(addr netip.Addr, trusted []netip.Prefix) bool {
	if !addr.IsValid() || len(trusted) == 0 {
		return false
	}
	unmapped := addr.Unmap()
	for _, pfx := range trusted {
		if pfx.Contains(unmapped) {
			return true
		}
	}
	return false
}

func parseAuditQuery(r *http.Request) AuditQuery {
	q := AuditQuery{}
	if v, err := strconv.Atoi(r.URL.Query().Get("limit")); err == nil {
		q.Limit = v
	}
	if v, err := strconv.ParseInt(r.URL.Query().Get("before"), 10, 64); err == nil && v > 0 {
		q.BeforeID = v
	}
	return q
}

func (s *Server) writeAuditList(w http.ResponseWriter, r *http.Request, q AuditQuery) {
	items, err := s.deps.Store.ListAudit(r.Context(), q)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to load audit log")
		return
	}
	resp := AuditListResponse{Items: items}
	limit := q.Limit
	if limit <= 0 {
		limit = auditDefaultLim
	}
	if len(items) == limit {
		resp.NextBefore = items[len(items)-1].ID
	}
	writeJSON(w, http.StatusOK, resp)
}

// handleListAudit: GET /api/v1/audit. MSP scope admins see every row
// including installation events; Client admins see only their Clients.
func (s *Server) handleListAudit(w http.ResponseWriter, r *http.Request) {
	if _, admin, ok := auth.PrincipalFromContext(r.Context()); !ok || admin == nil {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	s.writeAuditList(w, r, parseAuditQuery(r))
}

// handleClientAudit: GET /api/v1/clients/{clientID}/audit (behind RequireClientScope).
func (s *Server) handleClientAudit(w http.ResponseWriter, r *http.Request) {
	cid := r.PathValue("clientID")
	if !isUUIDLiteral(cid) {
		writeError(w, http.StatusNotFound, "client not found")
		return
	}
	q := parseAuditQuery(r)
	q.ClientID = cid
	s.writeAuditList(w, r, q)
}
