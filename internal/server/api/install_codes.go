// SPDX-License-Identifier: AGPL-3.0-only
package api

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/ruru-security/ruru/internal/server/auth"
	serverenroll "github.com/ruru-security/ruru/internal/server/enroll"
)

// B-045 install short-code constants.
const (
	InstallCodeLength         = 12
	InstallCodeKindWindows    = "windows"
	InstallCodeKindLinux      = "linux"
	InstallCodeLinuxTTL       = 15 * time.Minute
	InstallCodeWindowsDefault = 24 * time.Hour

	InstallCodeIPFailLimit    = 10
	InstallCodeIPFailWindow   = time.Hour
	InstallCodeGlobalAlertLim = 500
	InstallCodeGlobalAlertWin = time.Hour
	installCodeChildTokenTTL  = 10 * time.Minute
	crockfordAlphabet         = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
)

// InstallShortCode is the metadata returned when an install short code is minted.
// The plaintext code is never persisted; only SHA-256(code) is stored.
type InstallShortCode struct {
	ID        string    `json:"id"`
	TenantID  string    `json:"tenant_id"`
	TokenID   string    `json:"token_id"`
	Kind      string    `json:"kind"`
	MaxUses   int       `json:"max_uses"`
	ExpiresAt time.Time `json:"expires_at"`
	CreatedAt time.Time `json:"created_at"`
}

// RedeemedShortCode is the result of atomically redeeming a valid short code.
// It carries a freshly minted single-use 10-minute enrollment token for the
// redeeming device while incrementing the parent token's uses counter.
type RedeemedShortCode struct {
	ShortCodeID     string
	TenantID        string
	ParentTokenID   string
	Kind            string
	ChildTokenPlain string
	ChildTokenID    string
	ChildExpiresAt  time.Time
	RequireApproval bool
}

// GenerateInstallCode returns a cryptographically random 12-character Crockford
// Base32 short code (60 bits of entropy, zero modulo bias).
func GenerateInstallCode() (string, error) {
	var buf [8]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return "", err
	}
	v := binary.BigEndian.Uint64(buf[:])
	out := make([]byte, InstallCodeLength)
	for i := 0; i < InstallCodeLength; i++ {
		out[i] = crockfordAlphabet[(v>>(uint(i)*5))&0x1F]
	}
	return string(out), nil
}

// NormalizeInstallCode canonicalises a user-supplied Crockford Base32 short code
// (strips hyphens/spaces, uppercases, maps I/L->1 and O->0) and verifies it is
// exactly 12 valid Crockford Base32 characters.
func NormalizeInstallCode(raw string) (string, bool) {
	var b strings.Builder
	b.Grow(InstallCodeLength)
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if c == '-' || c == ' ' || c == '\t' || c == '\r' || c == '\n' {
			continue
		}
		if c >= 'a' && c <= 'z' {
			c -= 'a' - 'A'
		}
		switch c {
		case 'O':
			c = '0'
		case 'I', 'L':
			c = '1'
		}
		if strings.IndexByte(crockfordAlphabet, c) < 0 {
			return "", false
		}
		b.WriteByte(c)
		if b.Len() > InstallCodeLength {
			return "", false
		}
	}
	if b.Len() != InstallCodeLength {
		return "", false
	}
	return b.String(), true
}

// HashInstallCode hashes a normalised short code with SHA-256.
func HashInstallCode(normalized string) [32]byte {
	return sha256.Sum256([]byte(normalized))
}

// InstallCodeLimiter enforces
//   - At most 10 failed lookups per source IP per hour, then that IP is blocked for 1 hour.
//   - Never burns valid short codes globally (prevents network DoS).
//   - More than 500 failed lookups per hour installation-wide triggers an alert callback
//     (at most once per hour).
type InstallCodeLimiter struct {
	mu              sync.Mutex
	nowFn           func() time.Time
	ipFailures      map[string][]time.Time
	ipBlockedUntil  map[string]time.Time
	globalFailures  []time.Time
	lastGlobalAlert time.Time
}

// NewInstallCodeLimiter creates a limiter with an optional clock for tests.
func NewInstallCodeLimiter(nowFn func() time.Time) *InstallCodeLimiter {
	if nowFn == nil {
		nowFn = time.Now
	}
	return &InstallCodeLimiter{
		nowFn:          nowFn,
		ipFailures:     make(map[string][]time.Time),
		ipBlockedUntil: make(map[string]time.Time),
	}
}

func (l *InstallCodeLimiter) now() time.Time {
	if l != nil && l.nowFn != nil {
		return l.nowFn().UTC()
	}
	return time.Now().UTC()
}

// Allow reports whether sourceIP is currently allowed to attempt a short-code lookup.
func (l *InstallCodeLimiter) Allow(sourceIP string) bool {
	if l == nil {
		return true
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	if until, ok := l.ipBlockedUntil[sourceIP]; ok {
		if now.Before(until) {
			return false
		}
		delete(l.ipBlockedUntil, sourceIP)
	}
	return true
}

// RecordFailure records a failed short-code lookup from sourceIP. It returns:
//   - ipBlocked: true if this failure caused sourceIP to be blocked for 1 hour.
//   - raiseGlobalAlert: true if installation-wide failures exceeded 500 in the
//     last hour and no alert has been raised in the last hour.
func (l *InstallCodeLimiter) RecordFailure(sourceIP string) (ipBlocked bool, raiseGlobalAlert bool) {
	if l == nil {
		return false, false
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	cutoff := now.Add(-InstallCodeIPFailWindow)

	// Prune and append per-IP failures.
	recent := l.ipFailures[sourceIP][:0]
	for _, ts := range l.ipFailures[sourceIP] {
		if ts.After(cutoff) {
			recent = append(recent, ts)
		}
	}
	recent = append(recent, now)
	l.ipFailures[sourceIP] = recent
	if len(recent) >= InstallCodeIPFailLimit {
		l.ipBlockedUntil[sourceIP] = now.Add(InstallCodeIPFailWindow)
		delete(l.ipFailures, sourceIP)
		ipBlocked = true
	}

	// Bound map size under spoofed/distributed floods.
	if len(l.ipFailures) > 10000 {
		for k, list := range l.ipFailures {
			if len(list) == 0 || !list[len(list)-1].After(cutoff) {
				delete(l.ipFailures, k)
			}
		}
	}
	if len(l.ipBlockedUntil) > 10000 {
		for k, until := range l.ipBlockedUntil {
			if !now.Before(until) {
				delete(l.ipBlockedUntil, k)
			}
		}
	}

	// Prune and append global failures.
	gCutoff := now.Add(-InstallCodeGlobalAlertWin)
	gRecent := l.globalFailures[:0]
	for _, ts := range l.globalFailures {
		if ts.After(gCutoff) {
			gRecent = append(gRecent, ts)
		}
	}
	gRecent = append(gRecent, now)
	l.globalFailures = gRecent
	if len(gRecent) > InstallCodeGlobalAlertLim {
		if l.lastGlobalAlert.IsZero() || now.Sub(l.lastGlobalAlert) >= InstallCodeGlobalAlertWin {
			l.lastGlobalAlert = now
			raiseGlobalAlert = true
		}
	}
	return ipBlocked, raiseGlobalAlert
}

// --- MemStore implementation ---

type memShortCode struct {
	id        string
	tenantID  string
	tokenID   string
	codeHash  [32]byte
	kind      string
	expiresAt time.Time
	createdAt time.Time
}

func (m *MemStore) CreateInstallShortCode(_ context.Context, tenantID, tokenID, kind string, ttl time.Duration, _ string) (string, InstallShortCode, error) {
	if kind != InstallCodeKindWindows && kind != InstallCodeKindLinux {
		return "", InstallShortCode{}, errors.New("invalid install short code kind")
	}
	code, err := GenerateInstallCode()
	if err != nil {
		return "", InstallShortCode{}, err
	}
	h := HashInstallCode(code)
	now := time.Now().UTC()

	m.mu.Lock()
	defer m.mu.Unlock()
	tok, ok := m.tokensByID[tokenID]
	if !ok || tok.TenantID != tenantID || tok.Revoked || !tok.ExpiresAt.After(now) {
		return "", InstallShortCode{}, ErrNotFound
	}
	exp := now.Add(ttl)
	if exp.After(tok.ExpiresAt) {
		exp = tok.ExpiresAt
	}
	if m.shortCodesByHash == nil {
		m.shortCodesByHash = make(map[[32]byte]memShortCode)
	}
	id, err := newUUIDv4()
	if err != nil {
		return "", InstallShortCode{}, err
	}
	rec := memShortCode{
		id:        id,
		tenantID:  tenantID,
		tokenID:   tokenID,
		codeHash:  h,
		kind:      kind,
		expiresAt: exp,
		createdAt: now,
	}
	m.shortCodesByHash[h] = rec
	return code, InstallShortCode{
		ID:        id,
		TenantID:  tenantID,
		TokenID:   tokenID,
		Kind:      kind,
		MaxUses:   tok.MaxUses,
		ExpiresAt: exp,
		CreatedAt: now,
	}, nil
}

func (m *MemStore) RedeemInstallShortCode(_ context.Context, codeHash [32]byte, at time.Time) (RedeemedShortCode, error) {
	now := at.UTC()
	m.mu.Lock()
	defer m.mu.Unlock()

	rec, ok := m.shortCodesByHash[codeHash]
	if !ok || !rec.expiresAt.After(now) {
		return RedeemedShortCode{}, ErrNotFound
	}
	tok, ok := m.tokensByID[rec.tokenID]
	if !ok || tok.TenantID != rec.tenantID || tok.Revoked || !tok.ExpiresAt.After(now) || tok.Uses >= tok.MaxUses {
		return RedeemedShortCode{}, ErrNotFound
	}
	tok.Uses++
	tok.fillComputed()
	m.tokensByID[rec.tokenID] = tok

	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return RedeemedShortCode{}, err
	}
	childPlain := base64.RawURLEncoding.EncodeToString(raw)
	childHash := serverenroll.HashToken(childPlain)
	childExp := now.Add(installCodeChildTokenTTL)
	if childExp.After(tok.ExpiresAt) {
		childExp = tok.ExpiresAt
	}
	childID, err := newUUIDv4()
	if err != nil {
		return RedeemedShortCode{}, err
	}
	childTok := EnrollmentToken{
		ID:              childID,
		TenantID:        tok.TenantID,
		Label:           "Short code redemption",
		TokenHash:       childHash,
		MaxUses:         1,
		RequireApproval: tok.RequireApproval,
		ExpiresAt:       childExp,
		CreatedAt:       now,
	}
	childTok.fillComputed()
	m.tokensByID[childID] = childTok
	m.tokensByHash[childHash] = childID

	return RedeemedShortCode{
		ShortCodeID:     rec.id,
		TenantID:        rec.tenantID,
		ParentTokenID:   rec.tokenID,
		Kind:            rec.kind,
		ChildTokenPlain: childPlain,
		ChildTokenID:    childID,
		ChildExpiresAt:  childExp,
		RequireApproval: tok.RequireApproval,
	}, nil
}

// --- PgStore implementation ---

// CreateInstallShortCode stores SHA-256(code) bound to tenantID and tokenID under FORCE RLS.
func (s *PgStore) CreateInstallShortCode(ctx context.Context, tenantID, tokenID, kind string, ttl time.Duration, createdBy string) (string, InstallShortCode, error) {
	if kind != InstallCodeKindWindows && kind != InstallCodeKindLinux {
		return "", InstallShortCode{}, errors.New("invalid install short code kind")
	}
	code, err := GenerateInstallCode()
	if err != nil {
		return "", InstallShortCode{}, err
	}
	h := HashInstallCode(code)
	now := s.now().UTC()
	var out InstallShortCode
	err = s.in(ctx, tenantID, func(tx pgx.Tx) error {
		var tokExp time.Time
		var maxUses int
		if err := tx.QueryRow(ctx, `SELECT expires_at, max_uses FROM enrollment_tokens
			WHERE id = $1 AND tenant_id = $2 AND revoked_at IS NULL AND expires_at > $3`,
			tokenID, tenantID, now).Scan(&tokExp, &maxUses); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrNotFound
			}
			return err
		}
		exp := now.Add(ttl)
		if exp.After(tokExp) {
			exp = tokExp
		}
		var cb *string
		if isUUIDLiteral(strings.TrimSpace(createdBy)) {
			v := strings.TrimSpace(createdBy)
			cb = &v
		}
		var id string
		if err := tx.QueryRow(ctx, `INSERT INTO install_short_codes (tenant_id, token_id, code_hash, kind, expires_at, created_by, created_at)
			VALUES ($1, $2, $3, $4, $5, $6, $7) RETURNING id::text`,
			tenantID, tokenID, h[:], kind, exp, cb, now).Scan(&id); err != nil {
			return mapFK(err)
		}
		out = InstallShortCode{
			ID:        id,
			TenantID:  tenantID,
			TokenID:   tokenID,
			Kind:      kind,
			MaxUses:   maxUses,
			ExpiresAt: exp,
			CreatedAt: now,
		}
		return nil
	})
	if err != nil {
		return "", InstallShortCode{}, err
	}
	return code, out, nil
}

// RedeemInstallShortCode atomically validates a short code by its SHA-256 hash,
// consumes 1 use of its parent enrollment token, and mints a 10-minute 1-use
// child enrollment token for the enrolling device.
func (s *PgStore) RedeemInstallShortCode(ctx context.Context, codeHash [32]byte, at time.Time) (RedeemedShortCode, error) {
	now := at.UTC()
	var tenants []string
	if err := s.DB.InInstallation(ctx, false, false, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, "SELECT t::text FROM ruru_all_tenant_ids() AS t")
		if err != nil {
			return err
		}
		tenants, err = pgx.CollectRows(rows, pgx.RowTo[string])
		return err
	}); err != nil {
		return RedeemedShortCode{}, err
	}
	if len(tenants) == 0 {
		return RedeemedShortCode{}, ErrNotFound
	}

	var out RedeemedShortCode
	found := false
	err := s.DB.InTenants(ctx, tenants, false, func(tx pgx.Tx) error {
		var shortID, tenantID, tokenID, kind string
		err := tx.QueryRow(ctx, `SELECT id::text, tenant_id::text, token_id::text, kind
			FROM install_short_codes
			WHERE code_hash = $1 AND expires_at > $2`,
			codeHash[:], now).Scan(&shortID, &tenantID, &tokenID, &kind)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}

		var reqApproval bool
		var parentExp time.Time
		err = tx.QueryRow(ctx, `UPDATE enrollment_tokens
			SET uses = uses + 1
			WHERE id = $1 AND tenant_id = $2 AND revoked_at IS NULL AND expires_at > $3 AND uses < max_uses
			RETURNING require_approval, expires_at`,
			tokenID, tenantID, now).Scan(&reqApproval, &parentExp)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}

		raw := make([]byte, 32)
		if _, err := rand.Read(raw); err != nil {
			return err
		}
		childPlain := base64.RawURLEncoding.EncodeToString(raw)
		childHash := serverenroll.HashToken(childPlain)
		childExp := now.Add(installCodeChildTokenTTL)
		if childExp.After(parentExp) {
			childExp = parentExp
		}
		var childID string
		if err := tx.QueryRow(ctx, `INSERT INTO enrollment_tokens (tenant_id, token_hash, expires_at, max_uses, require_approval, label, created_at)
			VALUES ($1, $2, $3, 1, $4, 'Short code redemption', $5) RETURNING id::text`,
			tenantID, childHash[:], childExp, reqApproval, now).Scan(&childID); err != nil {
			return err
		}

		out = RedeemedShortCode{
			ShortCodeID:     shortID,
			TenantID:        tenantID,
			ParentTokenID:   tokenID,
			Kind:            kind,
			ChildTokenPlain: childPlain,
			ChildTokenID:    childID,
			ChildExpiresAt:  childExp,
			RequireApproval: reqApproval,
		}
		found = true
		return nil
	})
	if err != nil {
		return RedeemedShortCode{}, err
	}
	if !found {
		return RedeemedShortCode{}, ErrNotFound
	}
	return out, nil
}

// BuildWindowsSetupFilename builds the compact static-exe download filename
// `RuruSetup_<host-port>_<ca-pin-b64url>_<12char-code>.exe` (B-045).
func BuildWindowsSetupFilename(primaryServer string, caPin [32]byte, code string) string {
	hostPort := "localhost-8443"
	if u, err := url.Parse(primaryServer); err == nil && u.Host != "" {
		// Replace ':' (illegal in Windows filenames) with '-'.
		cleanHost := strings.ReplaceAll(u.Host, ":", "-")
		cleanHost = strings.ReplaceAll(cleanHost, "[", "")
		cleanHost = strings.ReplaceAll(cleanHost, "]", "")
		if cleanHost != "" {
			hostPort = cleanHost
		}
	}
	pinB64 := base64.RawURLEncoding.EncodeToString(caPin[:])
	return fmt.Sprintf("RuruSetup_%s_%s_%s.exe", hostPort, pinB64, code)
}

// BuildLinuxShortOneLiner builds the B-045 single-line subshell Linux installer
// command that downloads to a root-owned temp file with --pinnedpubkey (never
// curl | sh) and executes it.
func BuildLinuxShortOneLiner(primaryServer, spkiPinB64, code string) string {
	base := strings.TrimRight(primaryServer, "/")
	urlStr := fmt.Sprintf("%s/agent/v1/install/%s", base, code)
	pinFlag := ""
	if strings.TrimSpace(spkiPinB64) != "" {
		pinFlag = fmt.Sprintf(` --pinnedpubkey 'sha256//%s'`, spkiPinB64)
	}
	return fmt.Sprintf(
		`( set -e; TMPD=$(sudo mktemp -d); trap 'sudo rm -rf "$TMPD"' EXIT; sudo curl -fsSL --proto '=https' --tlsv1.3%s -o "$TMPD/install.sh" '%s' && sudo chmod 0700 "$TMPD/install.sh" && sudo sh "$TMPD/install.sh" )`,
		pinFlag, urlStr,
	)
}

// handleCreateInstallCode mints an enrollment token + B-045 short code after
// owner/admin passkey step-up. Never returns the raw enrollment token.
func (s *Server) handleCreateInstallCode(w http.ResponseWriter, r *http.Request) {
	if !requireWriteRole(w, r) {
		return
	}
	cid := r.PathValue("clientID")
	c, err := s.deps.Store.GetClient(r.Context(), cid)
	if err != nil {
		writeError(w, http.StatusNotFound, "client not found")
		return
	}
	var body struct {
		Label           string                  `json:"label"`
		Kind            string                  `json:"kind"`
		MaxUses         int                     `json:"max_uses"`
		TTLHours        int                     `json:"ttl_hours"`
		RequireApproval bool                    `json:"require_approval"`
		Servers         []string                `json:"servers,omitempty"`
		StepUp          *auth.ActionStepUpProof `json:"stepup,omitempty"`
	}
	if err := decodeJSONStrict(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	kind := strings.ToLower(strings.TrimSpace(body.Kind))
	if kind == "" {
		kind = InstallCodeKindWindows
	}
	// Gate macOS enrollment behind the mac_agent_enrollment feature flag.
	// Windows and Linux enrollment codes are always allowed.
	if kind == "darwin" {
		flags, err := s.deps.Store.GetFeatureFlags(r.Context())
		if err != nil || !flags.MacAgentEnrollment {
			writeError(w, http.StatusNotFound, "not found")
			return
		}
	}
	if kind != InstallCodeKindWindows && kind != InstallCodeKindLinux && kind != "darwin" {
		writeError(w, http.StatusBadRequest, "kind must be windows, linux, or darwin")
		return
	}
	if strings.TrimSpace(body.Label) == "" {
		if kind == InstallCodeKindLinux {
			body.Label = "Linux short code"
		} else {
			body.Label = "Windows installer"
		}
	}
	if body.MaxUses <= 0 {
		if kind == InstallCodeKindLinux {
			body.MaxUses = 1
		} else {
			body.MaxUses = 10
		}
	}
	var codeTTL time.Duration
	if kind == InstallCodeKindLinux {
		codeTTL = InstallCodeLinuxTTL
		if body.TTLHours <= 0 {
			body.TTLHours = 1
		}
	} else {
		switch body.TTLHours {
		case 1:
			codeTTL = time.Hour
		case 168:
			codeTTL = 7 * 24 * time.Hour
		default:
			body.TTLHours = 24
			codeTTL = InstallCodeWindowsDefault
		}
	}

	target := canonicalTokenTarget(cid, body.Label, body.MaxUses, body.TTLHours, body.RequireApproval, body.Servers)
	if !s.requireActionStepUp(w, r, StepUpActionTokenCreate, target, body.StepUp) {
		return
	}

	_, storedAddrs, _, _, _ := s.deps.Store.GetInstallationMeta(r.Context())
	addrs, err := chooseInstallerServers(target.Servers, s.deps.DetectedAgentAddresses, storedAddrs, s.deps.DefaultAgentPort)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	_, tok, err := s.deps.Store.CreateToken(r.Context(), target.ClientID, target.Label, target.MaxUses, time.Duration(target.TTLHours)*time.Hour, target.RequireApproval)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to create enrollment token")
		return
	}

	actorID := ""
	actorEmail := "system"
	if _, adm, ok := auth.PrincipalFromContext(r.Context()); ok {
		actorID = adm.ID
		if strings.TrimSpace(adm.Email) != "" {
			actorEmail = adm.Email
		}
	}
	code, shortRec, err := s.deps.Store.CreateInstallShortCode(r.Context(), target.ClientID, tok.ID, kind, codeTTL, actorID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to create install short code")
		return
	}

	_ = s.deps.Store.AppendAudit(r.Context(), AuditEntry{
		ClientID: target.ClientID,
		Actor:    actorEmail,
		Action:   "install_code.create",
		Target:   shortRec.ID,
		Details: map[string]string{
			"kind":       kind,
			"token_id":   tok.ID,
			"max_uses":   fmt.Sprintf("%d", tok.MaxUses),
			"expires_at": shortRec.ExpiresAt.UTC().Format(time.RFC3339),
		},
		At: time.Now().UTC(),
	})

	var caPin [32]byte
	var caPinHex, spkiPinB64 string
	if s.deps.CA != nil {
		caPin = s.deps.CA.Pin()
		caPinHex = hex.EncodeToString(caPin[:])
		spkiPinB64 = base64.StdEncoding.EncodeToString(caPin[:])
	}
	if strings.TrimSpace(s.deps.AgentServerSPKIPin) != "" {
		spkiPinB64 = strings.TrimSpace(s.deps.AgentServerSPKIPin)
	}

	resp := map[string]any{
		"id":          shortRec.ID,
		"client_id":   c.ID,
		"client_name": c.Name,
		"token_id":    tok.ID,
		"kind":        kind,
		"code":        code,
		"max_uses":    tok.MaxUses,
		"expires_at":  shortRec.ExpiresAt.UTC().Format(time.RFC3339),
		"ca_pin":      caPinHex,
		"servers":     addrs,
	}
	if kind == InstallCodeKindWindows {
		fn := BuildWindowsSetupFilename(addrs[0], caPin, code)
		resp["windows_filename"] = fn
		resp["windows_download_url"] = fmt.Sprintf("/api/v1/clients/%s/ruru-setup.exe?filename=%s", c.ID, url.QueryEscape(fn))
	} else {
		resp["linux_command"] = BuildLinuxShortOneLiner(addrs[0], spkiPinB64, code)
		resp["spki_pin_sha256"] = spkiPinB64
	}

	writeJSON(w, http.StatusCreated, resp)
}

var reSafeWindowsSetupFilename = regexp.MustCompile(`^RuruSetup_[A-Za-z0-9._-]{1,128}_[A-Za-z0-9_-]{43}_[0-9A-HJKMNP-TV-Z]{12}\.exe$`)

// handleDownloadWindowsSetup streams the unmodified static windows-amd64/ruru-setup.exe
// binary with the requested RuruSetup_<host>_<pin>_<code>.exe filename so Authenticode
// signatures remain intact (B-045).
func (s *Server) handleDownloadWindowsSetup(w http.ResponseWriter, r *http.Request) {
	if !requireWriteRole(w, r) {
		return
	}
	fn := strings.TrimSpace(r.URL.Query().Get("filename"))
	if !reSafeWindowsSetupFilename.MatchString(fn) {
		writeError(w, http.StatusBadRequest, "invalid setup filename")
		return
	}
	if strings.TrimSpace(s.deps.ReleaseDir) == "" {
		writeError(w, http.StatusNotFound, "Windows setup binary is not available on this server")
		return
	}
	root, err := os.OpenRoot(s.deps.ReleaseDir)
	if err != nil {
		writeError(w, http.StatusNotFound, "Windows setup binary is not available on this server")
		return
	}
	defer func() { _ = root.Close() }()

	f, err := root.Open("windows-amd64/ruru-setup.exe")
	if err != nil {
		writeError(w, http.StatusNotFound, "Windows setup binary (ruru-setup.exe) is not available in releases")
		return
	}
	defer func() { _ = f.Close() }()

	info, err := f.Stat()
	if err != nil || info.IsDir() {
		writeError(w, http.StatusNotFound, "Windows setup binary is not available")
		return
	}

	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, fn))
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	http.ServeContent(w, r, fn, info.ModTime(), f)
}
