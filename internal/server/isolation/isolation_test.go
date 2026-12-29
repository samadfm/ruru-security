// SPDX-License-Identifier: AGPL-3.0-only
package isolation

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/ruru-security/ruru/internal/approval"
	"github.com/ruru-security/ruru/internal/server/auth"
	serversync "github.com/ruru-security/ruru/internal/server/sync"
)

type keyPair struct {
	key  approval.Key
	priv ed25519.PrivateKey
	cnt  uint32
}

func newKeyPair(t *testing.T, credID string) *keyPair {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	return &keyPair{
		key: approval.Key{
			CredentialID: []byte(credID),
			Alg:          approval.AlgEdDSA,
			PublicKey:    pub,
		},
		priv: priv,
	}
}

func (k *keyPair) assert(t *testing.T, challenge []byte, rp approval.RelyingParty) approval.Assertion {
	t.Helper()
	cd, _ := json.Marshal(map[string]any{
		"type":        "webauthn.get",
		"challenge":   base64.RawURLEncoding.EncodeToString(challenge),
		"origin":      rp.Origin,
		"crossOrigin": false,
	})
	rpHash := sha256.Sum256([]byte(rp.ID))
	k.cnt++
	ad := append(rpHash[:], 0x05, byte(k.cnt>>24), byte(k.cnt>>16), byte(k.cnt>>8), byte(k.cnt))
	cdHash := sha256.Sum256(cd)
	signed := append(append([]byte{}, ad...), cdHash[:]...)
	return approval.Assertion{
		CredentialID:      k.key.CredentialID,
		AuthenticatorData: ad,
		ClientDataJSON:    cd,
		Signature:         ed25519.Sign(k.priv, signed),
	}
}

func (k *keyPair) register(t *testing.T, challenge []byte, rp approval.RelyingParty) approval.Registration {
	t.Helper()
	cd, _ := json.Marshal(map[string]any{
		"type":        "webauthn.create",
		"challenge":   base64.RawURLEncoding.EncodeToString(challenge),
		"origin":      rp.Origin,
		"crossOrigin": false,
	})
	rpHash := sha256.Sum256([]byte(rp.ID))
	ad := append([]byte{}, rpHash[:]...)
	ad = append(ad, 0x45, 0, 0, 0, 0)
	ad = append(ad, make([]byte, 16)...)
	credID := k.key.CredentialID
	ad = append(ad, byte(len(credID)>>8), byte(len(credID)))
	ad = append(ad, credID...)
	cose := isoCBORMap([]isoKV{{1, 1}, {3, -8}, {-1, 6}, {-2, k.key.PublicKey}})
	ad = append(ad, cose...)
	att := isoCBORMap([]isoKV{{"fmt", "none"}, {"attStmt", isoCBORMap(nil)}, {"authData", ad}})
	return approval.Registration{ClientDataJSON: cd, AttestationObject: att}
}

type isoKV struct{ k, v any }
type isoRaw []byte

func isoCBORHdr(major byte, n uint64) []byte {
	switch {
	case n < 24:
		return []byte{major<<5 | byte(n)}
	case n < 256:
		return []byte{major<<5 | 24, byte(n)}
	case n < 65536:
		return []byte{major<<5 | 25, byte(n >> 8), byte(n)}
	default:
		b := []byte{major<<5 | 26, 0, 0, 0, 0}
		binary.BigEndian.PutUint32(b[1:], uint32(n)) // #nosec G115 -- test helper.
		return b
	}
}

func isoCBORVal(v any) []byte {
	switch x := v.(type) {
	case int:
		if x >= 0 {
			return isoCBORHdr(0, uint64(x))
		}
		return isoCBORHdr(1, uint64(-1-x))
	case []byte:
		return append(isoCBORHdr(2, uint64(len(x))), x...)
	case string:
		return append(isoCBORHdr(3, uint64(len(x))), x...)
	case isoRaw:
		return x
	}
	panic("unsupported cbor value")
}

func isoCBORMap(items []isoKV) isoRaw {
	out := isoCBORHdr(5, uint64(len(items)))
	for _, kv := range items {
		out = append(out, isoCBORVal(kv.k)...)
		out = append(out, isoCBORVal(kv.v)...)
	}
	return isoRaw(out)
}

type actor struct {
	label     string
	mspIndex  int
	role      auth.Role
	tenantID  string // empty for MSP-wide roles
	admin     *auth.Admin
	cookieTok string
	sess      *auth.Session
}

type mspStack struct {
	name    string
	rp      approval.RelyingParty
	authSvc *auth.Service
	hbStore *serversync.HeartbeatStore
	hub     *serversync.EventHub
	router  http.Handler
	clients []string
}

type authBasedTenantAuthorizer struct {
	admins map[string]*auth.Admin
}

func (a *authBasedTenantAuthorizer) CanAccessTenant(_ context.Context, adminID, tenantID string) (bool, error) {
	adm, ok := a.admins[adminID]
	if !ok {
		return false, nil
	}
	return adm.CanAccessTenant(tenantID), nil
}

func buildMSPStack(t *testing.T, name, host string, clients []string, nowFn func() time.Time) (*mspStack, []actor) {
	t.Helper()
	rp := approval.RelyingParty{ID: host, Origin: "https://" + host}
	svc, err := auth.NewService(auth.Config{RP: rp, Now: nowFn})
	if err != nil {
		t.Fatalf("NewService(%s): %v", name, err)
	}

	ctx := context.Background()
	hbStore := serversync.NewHeartbeatStore(nil, serversync.HeartbeatConfig{Now: nowFn})
	adminIndex := make(map[string]*auth.Admin)
	hub := serversync.NewEventHub(&authBasedTenantAuthorizer{admins: adminIndex}, time.Second)

	// Build separated /api/msp/v1 and /api/client/v1 routes using real T-063 middleware.
	mux := http.NewServeMux()
	withSession := auth.RequireSession(svc, rp.Origin)

	writeGuard := func(tid string, next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, adm, ok := auth.PrincipalFromContext(r.Context())
			if !ok || !adm.CanWriteTenant(tid) {
				http.Error(w, "write permission denied", http.StatusForbidden)
				return
			}
			next.ServeHTTP(w, r)
		})
	}

	// MSP-only endpoints.
	for _, ep := range []string{"/api/msp/v1/clients", "/api/msp/v1/settings"} {
		mux.Handle(ep, withSession(auth.RequireMSPScope()(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(name))
		}))))
	}

	// Client-scoped endpoints: tenant ID extracted from path /api/client/v1/tenants/{tid}/...
	extractTenant := func(r *http.Request) string {
		parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
		// api / client / v1 / tenants / <tid> / <resource>
		if len(parts) >= 5 && parts[3] == "tenants" {
			return parts[4]
		}
		return ""
	}
	for _, resource := range []string{"devices", "alerts", "policies"} {
		pattern := "/api/client/v1/tenants/{tid}/" + resource
		mux.Handle(pattern, withSession(auth.RequireClientScope(extractTenant)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			tid := extractTenant(r)
			if r.Method != http.MethodGet {
				writeGuard(tid, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
					w.WriteHeader(http.StatusOK)
					_, _ = w.Write([]byte(tid))
				})).ServeHTTP(w, r)
				return
			}
			// Return only devices belonging to tid from HeartbeatStore.
			list := hbStore.ListByTenant(tid)
			_ = json.NewEncoder(w).Encode(list)
		}))))
	}

	login := func(email string, kp *keyPair) (string, *auth.Session) {
		chID, ch, err := svc.BeginPasskeyLogin(ctx, email, "192.0.2.10:5000")
		if err != nil {
			t.Fatalf("BeginPasskeyLogin(%s): %v", email, err)
		}
		tok, sess, err := svc.CompletePasskeyLogin(ctx, chID, email, "", kp.assert(t, ch, rp), "192.0.2.10:5000")
		if err != nil {
			t.Fatalf("CompletePasskeyLogin(%s): %v", email, err)
		}
		return tok, sess
	}

	var actors []actor
	mspIdx := 0
	if name == "msp2" {
		mspIdx = 1
	}

	// 1. Owner
	ownerKP := newKeyPair(t, name+"-owner")
	ownerEmail := "owner@" + host
	regID, regCh, err := svc.BeginPasskeyRegistration(ctx, ownerEmail, "192.0.2.10:5000")
	if err != nil {
		t.Fatalf("BeginPasskeyRegistration owner: %v", err)
	}
	owner, _, err := svc.CreateOwner(ctx, regID, ownerEmail, name+" Owner", "", ownerKP.register(t, regCh, rp))
	if err != nil {
		t.Fatalf("CreateOwner(%s): %v", name, err)
	}
	adminIndex[owner.ID] = owner
	tok, sess := login(owner.Email, ownerKP)
	actors = append(actors, actor{label: name + "/owner", mspIndex: mspIdx, role: auth.RoleOwner, admin: owner, cookieTok: tok, sess: sess})

	// 2. MSP Admin
	mspKP := newKeyPair(t, name+"-mspadmin")
	mspEmail := "mspadmin@" + host
	inv, _, err := svc.CreateInvite(ctx, owner.ID, mspEmail, auth.RoleMSPAdmin, nil)
	if err != nil {
		t.Fatalf("CreateInvite mspadmin: %v", err)
	}
	mRegID, mRegCh, err := svc.BeginPasskeyRegistration(ctx, mspEmail, "192.0.2.10:5001")
	if err != nil {
		t.Fatalf("BeginPasskeyRegistration mspadmin: %v", err)
	}
	mspAdm, err := svc.AcceptInvite(ctx, mRegID, inv, name+" MSP Admin", "", mspKP.register(t, mRegCh, rp))
	if err != nil {
		t.Fatalf("AcceptInvite mspadmin: %v", err)
	}
	adminIndex[mspAdm.ID] = mspAdm
	tok, sess = login(mspAdm.Email, mspKP)
	actors = append(actors, actor{label: name + "/msp_admin", mspIndex: mspIdx, role: auth.RoleMSPAdmin, admin: mspAdm, cookieTok: tok, sess: sess})

	// 3. Per-Client roles (Client Admin, Analyst, Viewer) for each Client under this MSP.
	for ci, tid := range clients {
		for _, role := range []auth.Role{auth.RoleClientAdmin, auth.RoleAnalyst, auth.RoleViewer} {
			email := fmt.Sprintf("%s-c%d@%s", role, ci+1, host)
			kp := newKeyPair(t, email)
			invTok, _, err := svc.CreateInvite(ctx, owner.ID, email, role, []string{tid})
			if err != nil {
				t.Fatalf("CreateInvite(%s): %v", email, err)
			}
			cRegID, cRegCh, err := svc.BeginPasskeyRegistration(ctx, email, "192.0.2.10:5002")
			if err != nil {
				t.Fatalf("BeginPasskeyRegistration(%s): %v", email, err)
			}
			adm, err := svc.AcceptInvite(ctx, cRegID, invTok, email, "", kp.register(t, cRegCh, rp))
			if err != nil {
				t.Fatalf("AcceptInvite(%s): %v", email, err)
			}
			adminIndex[adm.ID] = adm
			tok, sess := login(email, kp)
			actors = append(actors, actor{
				label:     fmt.Sprintf("%s/c%d/%s", name, ci+1, role),
				mspIndex:  mspIdx,
				role:      role,
				tenantID:  tid,
				admin:     adm,
				cookieTok: tok,
				sess:      sess,
			})
		}

		// Seed 2 devices per Client using real X.509 certificate extraction.
		seedTenantDevices(t, hbStore, tid, 2)
	}

	return &mspStack{
		name:    name,
		rp:      rp,
		authSvc: svc,
		hbStore: hbStore,
		hub:     hub,
		router:  mux,
		clients: clients,
	}, actors
}

func seedTenantDevices(t *testing.T, hbStore *serversync.HeartbeatStore, tenantID string, count int) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	u, _ := url.Parse("urn:ruru:tenant:" + tenantID)
	for i := 1; i <= count; i++ {
		devID := fmt.Sprintf("%s%04d", tenantID[:32], i)
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(int64(i)),
			Subject:      pkix.Name{CommonName: devID},
			NotBefore:    time.Now().Add(-time.Hour),
			NotAfter:     time.Now().Add(24 * time.Hour),
			ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
			URIs:         []*url.URL{u},
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
		if err != nil {
			t.Fatalf("CreateCertificate: %v", err)
		}
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatalf("ParseCertificate: %v", err)
		}
		id, err := serversync.ExtractCertIdentity(cert)
		if err != nil {
			t.Fatalf("ExtractCertIdentity: %v", err)
		}
		if err := hbStore.Record(serversync.Heartbeat{
			TenantID:     id.TenantID,
			DeviceID:     id.DeviceID,
			PostureScore: 88,
		}); err != nil {
			t.Fatalf("HeartbeatStore.Record: %v", err)
		}
	}
}

// TestCrossTenantIsolationMatrix2MSPs4ClientsAllRoles verifies T-073:
// 2 MSP installations, 4 Clients, every role tested against every MSP endpoint,
// every Client endpoint (GET + POST), every HeartbeatStore read, and every live
// EventHub stream -> strictly 0 cross-tenant reads, writes, or stream leaks.
func TestCrossTenantIsolationMatrix2MSPs4ClientsAllRoles(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 1, 21, 30, 0, 0, time.UTC)
	nowFn := func() time.Time { return now }

	c1 := "11111111-1111-1111-1111-111111111111"
	c2 := "22222222-2222-2222-2222-222222222222"
	c3 := "33333333-3333-3333-3333-333333333333"
	c4 := "44444444-4444-4444-4444-444444444444"

	msp1, actors1 := buildMSPStack(t, "msp1", "msp1.example.co.nz", []string{c1, c2}, nowFn)
	msp2, actors2 := buildMSPStack(t, "msp2", "msp2.example.co.nz", []string{c3, c4}, nowFn)

	stacks := []*mspStack{msp1, msp2}
	allActors := append(append([]actor(nil), actors1...), actors2...)
	allClients := []string{c1, c2, c3, c4}

	// 1. HTTP Endpoint Matrix: every actor x both MSPs x MSP routes + Client routes (GET & POST).
	for _, act := range allActors {
		for sIdx, st := range stacks {
			sameMSP := act.mspIndex == sIdx

			// 1a. MSP-level routes (/api/msp/v1/clients, /api/msp/v1/settings).
			for _, path := range []string{"/api/msp/v1/clients", "/api/msp/v1/settings"} {
				for _, method := range []string{http.MethodGet, http.MethodPost} {
					req := httptest.NewRequest(method, path, nil)
					req.AddCookie(auth.BuildSessionCookie(act.cookieTok))
					if method == http.MethodPost {
						req.Header.Set("Origin", st.rp.Origin)
						req.Header.Set(auth.RequestHeaderName, auth.RequestHeaderValue)
						req.Header.Set(auth.CSRFHeaderName, auth.CSRFTokenForSession(act.sess))
					}
					rec := httptest.NewRecorder()
					st.router.ServeHTTP(rec, req)

					wantCode := http.StatusUnauthorized
					if sameMSP {
						if act.admin.IsMSPScope() {
							wantCode = http.StatusOK
						} else {
							wantCode = http.StatusForbidden
						}
					}
					if rec.Code != wantCode {
						t.Fatalf("actor=%s target=%s %s %s: got %d want %d",
							act.label, st.name, method, path, rec.Code, wantCode)
					}
				}
			}

			// 1b. Client-level routes across ALL 4 Clients (devices, alerts, policies).
			for _, tid := range allClients {
				for _, res := range []string{"devices", "alerts", "policies"} {
					path := fmt.Sprintf("/api/client/v1/tenants/%s/%s", tid, res)
					for _, method := range []string{http.MethodGet, http.MethodPost} {
						req := httptest.NewRequest(method, path, nil)
						req.AddCookie(auth.BuildSessionCookie(act.cookieTok))
						if method == http.MethodPost {
							req.Header.Set("Origin", st.rp.Origin)
							req.Header.Set(auth.RequestHeaderName, auth.RequestHeaderValue)
							req.Header.Set(auth.CSRFHeaderName, auth.CSRFTokenForSession(act.sess))
						}
						rec := httptest.NewRecorder()
						st.router.ServeHTTP(rec, req)

						wantCode := http.StatusUnauthorized
						if sameMSP {
							if !act.admin.CanAccessTenant(tid) {
								wantCode = http.StatusForbidden
							} else if method == http.MethodPost {
								// Check if the admin has write access for this tenant.
								// Per B-057 permission matrix: Owner, MSP Admin, Technician (assigned), Client Admin may write.
								// Analyst, Escalation Partner, Viewer, Client Read Only, MSP Read Only may not.
								if !act.admin.CanWriteTenant(tid) {
									wantCode = http.StatusForbidden
								} else {
									wantCode = http.StatusOK
								}
							} else {
								wantCode = http.StatusOK
							}
						}
						if rec.Code != wantCode {
							t.Fatalf("actor=%s target=%s %s %s: got %d want %d",
								act.label, st.name, method, path, rec.Code, wantCode)
						}

						// On every allowed GET, verify returned records belong strictly to tid.
						if rec.Code == http.StatusOK && method == http.MethodGet {
							var list []serversync.Heartbeat
							if err := json.Unmarshal(rec.Body.Bytes(), &list); err != nil {
								t.Fatalf("decode response for %s %s: %v", act.label, path, err)
							}
							for _, hb := range list {
								if hb.TenantID != tid {
									t.Fatalf("CROSS-TENANT DATA LEAK: requested %s got %s", tid, hb.TenantID)
								}
							}
						}
					}
				}
			}
		}
	}

	// 2. HeartbeatStore cross-tenant lookup isolation.
	if _, ok := msp1.hbStore.Get(c2, c1[:32]+"0001"); ok {
		t.Fatal("CROSS-TENANT LEAK: HeartbeatStore.Get returned C1 device under C2")
	}

	// 3. Live EventHub subscription + delivery isolation across all 4 Clients.
	ctx := context.Background()
	for sIdx, st := range stacks {
		for _, act := range allActors {
			if act.mspIndex != sIdx || act.tenantID == "" {
				continue
			}
			// Foreign tenants MUST fail Subscribe with ErrTenantForbidden.
			for _, tid := range allClients {
				if tid == act.tenantID {
					continue
				}
				if _, _, err := st.hub.Subscribe(ctx, act.admin.ID, tid, "*", 8); !errors.Is(err, serversync.ErrTenantForbidden) {
					t.Fatalf("actor=%s subscribed to foreign tenant %s: err=%v", act.label, tid, err)
				}
			}
		}

		// Subscribe 1 admin per Client on this MSP, publish events to all 4 Clients, verify 0 leaks.
		subs := make(map[string]<-chan serversync.Event)
		var unsubs []func()
		for _, tid := range st.clients {
			for _, act := range allActors {
				if act.mspIndex == sIdx && act.tenantID == tid && act.role == auth.RoleClientAdmin {
					ch, unsub, err := st.hub.Subscribe(ctx, act.admin.ID, tid, "alert.new", 32)
					if err != nil {
						t.Fatalf("Subscribe(%s, %s): %v", act.label, tid, err)
					}
					subs[tid] = ch
					unsubs = append(unsubs, unsub)
					break
				}
			}
		}
		for _, tid := range allClients {
			if err := st.hub.Publish(ctx, serversync.Event{
				TenantID: tid,
				Topic:    "alert.new",
				Payload:  json.RawMessage(`{"sev":"high"}`),
			}); err != nil {
				t.Fatalf("Publish(%s): %v", tid, err)
			}
		}
		for wantTID, ch := range subs {
			select {
			case ev := <-ch:
				if ev.TenantID != wantTID {
					t.Fatalf("CROSS-TENANT STREAM LEAK: want %s got %s", wantTID, ev.TenantID)
				}
			case <-time.After(time.Second):
				t.Fatalf("missing expected event for tenant %s", wantTID)
			}
			select {
			case extra := <-ch:
				t.Fatalf("CROSS-TENANT STREAM LEAK: unexpected extra event for tenant %s on %s stream", extra.TenantID, wantTID)
			default:
			}
		}
		for _, u := range unsubs {
			u()
		}
	}
}

// TestPostgresMigrationsEnforceForceRowLevelSecurityOnAllTenantTables verifies
// across EVERY SQL migration in server/migrations/*.sql that every table
// carrying a tenant_id or client_id column has BOTH ENABLE ROW LEVEL SECURITY
// and FORCE ROW LEVEL SECURITY configured (either explicitly or via the RLS
// FOREACH loop).
func TestPostgresMigrationsEnforceForceRowLevelSecurityOnAllTenantTables(t *testing.T) {
	t.Parallel()

	migDir := filepath.Join("..", "..", "..", "server", "migrations")
	entries, err := os.ReadDir(migDir)
	if err != nil {
		t.Fatalf("read migrations dir: %v", err)
	}
	var allSQL strings.Builder
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".sql") {
			continue
		}
		data, err := os.ReadFile(filepath.Join(migDir, e.Name())) // #nosec G304 -- static repo-relative migration directory.
		if err != nil {
			t.Fatalf("read %s: %v", e.Name(), err)
		}
		allSQL.Write(data)
		allSQL.WriteString("\n")
	}
	text := allSQL.String()

	// Extract tables covered by the FOREACH RLS loop (verify the loop applies ENABLE + FORCE + POLICY).
	loopCovered := make(map[string]bool)
	reLoop := regexp.MustCompile(`(?ms)FOREACH\s+t\s+IN\s+ARRAY\s+ARRAY\[(.*?)\]\s*LOOP(.*?)END LOOP;`)
	if lm := reLoop.FindStringSubmatch(text); len(lm) == 3 {
		body := lm[2]
		if !strings.Contains(body, "ENABLE ROW LEVEL SECURITY") ||
			!strings.Contains(body, "FORCE ROW LEVEL SECURITY") ||
			!strings.Contains(body, "CREATE POLICY tenant_isolation") {
			t.Fatal("0001_init.sql RLS FOREACH loop is missing ENABLE/FORCE/POLICY clauses")
		}
		reQuoted := regexp.MustCompile(`'([a-z_]+)'`)
		for _, qm := range reQuoted.FindAllStringSubmatch(lm[1], -1) {
			loopCovered[qm[1]] = true
		}
	}

	reTable := regexp.MustCompile(`(?ms)CREATE TABLE(?:\s+IF NOT EXISTS)?\s+([a-z_]+)\s*\((.*?)\)(?:\s+PARTITION BY[^;]*)?;`)
	matches := reTable.FindAllStringSubmatch(text, -1)
	if len(matches) == 0 {
		t.Fatal("failed to parse any tables from migrations")
	}

	reTenantOrClientCol := regexp.MustCompile(`\b(tenant_id|client_id)\b`)
	seen := map[string]bool{}
	checked := 0
	for _, m := range matches {
		tableName := m[1]
		body := m[2]
		if seen[tableName] {
			continue
		}
		if !reTenantOrClientCol.MatchString(body) {
			continue
		}
		seen[tableName] = true
		checked++
		if loopCovered[tableName] {
			continue
		}
		enableClause := fmt.Sprintf("ALTER TABLE %s ENABLE ROW LEVEL SECURITY;", tableName)
		forceClause := fmt.Sprintf("ALTER TABLE %s FORCE ROW LEVEL SECURITY;", tableName)
		if !strings.Contains(text, enableClause) {
			t.Errorf("tenant/client table %s missing %q across migrations", tableName, enableClause)
		}
		if !strings.Contains(text, forceClause) {
			t.Errorf("tenant/client table %s missing %q across migrations", tableName, forceClause)
		}
	}
	if checked < 15 {
		t.Fatalf("expected at least 15 tenant/client tables across all migrations, checked %d", checked)
	}
}
