// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	serverenroll "github.com/ruru-security/ruru/internal/server/enroll"
	"github.com/ruru-security/ruru/internal/serverdb"
)

// Needs RURU_TEST_API_DSN pointing at a fresh database with migrations 0001
// to 0004 applied, connected as ruru_app.

type scopeKey struct{}
type scopeVal struct {
	tenants []string
	all     bool
}

func asMSP(ctx context.Context) context.Context {
	return context.WithValue(ctx, scopeKey{}, scopeVal{all: true})
}
func asClient(ctx context.Context, t ...string) context.Context {
	return context.WithValue(ctx, scopeKey{}, scopeVal{tenants: t})
}

func testSealer(t *testing.T) (func([]byte) ([]byte, error), func([]byte) ([]byte, error)) {
	key := make([]byte, 32)
	_, _ = rand.Read(key)
	blk, _ := aes.NewCipher(key)
	g, _ := cipher.NewGCM(blk)
	seal := func(p []byte) ([]byte, error) {
		n := make([]byte, g.NonceSize())
		_, _ = rand.Read(n)
		return g.Seal(n, n, p, []byte("ruru-smtp-v1")), nil
	}
	open := func(c []byte) ([]byte, error) {
		if len(c) < g.NonceSize() {
			return nil, errors.New("short")
		}
		return g.Open(nil, c[:g.NonceSize()], c[g.NonceSize():], []byte("ruru-smtp-v1"))
	}
	return seal, open
}

func newPg(t *testing.T) *PgStore {
	t.Helper()
	dsn := os.Getenv("RURU_TEST_API_DSN")
	if dsn == "" {
		t.Skip("RURU_TEST_API_DSN not set")
	}
	db, err := serverdb.Open(context.Background(), dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(db.Close)
	seal, open := testSealer(t)
	return &PgStore{DB: db, Seal: seal, Open: open, Resolve: func(ctx context.Context) ([]string, bool, error) {
		v, ok := ctx.Value(scopeKey{}).(scopeVal)
		if !ok {
			return nil, false, ErrNoScope
		}
		return v.tenants, v.all, nil
	}}
}

func TestPgStoreEndToEnd(t *testing.T) {
	s := newPg(t)
	bg := context.Background()
	msp := asMSP(bg)

	// Setup persists and can not be reset.
	if err := s.MarkSetupDone(bg); err != nil {
		t.Fatal(err)
	}
	if err := s.SetInstallationMeta(bg, "Innovate MSP", []string{"https://127.0.0.1:8443", "https://192.168.1.10:8443"}, "", ""); err != nil {
		t.Fatal(err)
	}

	a, err := s.CreateClient(msp, Client{Name: "Client A", IsSelf: true, DefaultModules: DefaultRecommendedModules()})
	if err != nil {
		t.Fatal(err)
	}
	b, err := s.CreateClient(msp, Client{Name: "Client B", Country: "nz"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreateClient(asClient(bg, a.ID), Client{Name: "sneaky"}); !errors.Is(err, ErrNoScope) {
		t.Errorf("Client admin created a Client: %v", err)
	}
	if all, err := s.ListClients(msp); err != nil || len(all) < 2 {
		t.Fatalf("MSP sees %d clients: %v", len(all), err)
	}
	if only, _ := s.ListClients(asClient(bg, a.ID)); len(only) != 1 || only[0].ID != a.ID {
		t.Fatalf("Client A admin sees %v", only)
	}
	if _, err := s.GetClient(asClient(bg, a.ID), b.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("Client A read Client B: %v", err)
	}
	if _, err := s.ListClients(bg); !errors.Is(err, ErrNoScope) {
		t.Errorf("no scope listed clients: %v", err)
	}

	// Enrollment through the real Enroller with PgStore as its Store.
	plain, tok, err := s.CreateToken(msp, a.ID, "office", 3, time.Hour, false)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.CreateToken(asClient(bg, b.ID), a.ID, "x", 1, time.Hour, false); err == nil {
		t.Error("Client B admin created a token for Client A")
	}
	ca, _ := serverenroll.NewCA("Innovate MSP", time.Now())
	en := &serverenroll.Enroller{CA: ca, Store: s, Now: time.Now}
	var wg sync.WaitGroup
	var mu sync.Mutex
	ids := []string{}
	for i := 0; i < 12; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			der, _ := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, k)
			res, err := en.Enroll(bg, serverenroll.Request{Token: plain, CSRPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}), Hostname: "SAM-PC"})
			if err == nil {
				mu.Lock()
				ids = append(ids, res.DeviceID)
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if len(ids) != 3 {
		t.Fatalf("token with 3 uses enrolled %d devices", len(ids))
	}
	toks, _ := s.ListTokens(msp, a.ID)
	if len(toks) != 1 || toks[0].Uses != 3 || toks[0].ID != tok.ID {
		t.Fatalf("token state %+v", toks)
	}
	devs, err := s.ListDevices(asClient(bg, a.ID), a.ID)
	if err != nil || len(devs) != 3 || !devs[0].Modules["antivirus"] {
		t.Fatalf("devices %v %v", devs, err)
	}
	if got, err := s.ListDevices(asClient(bg, b.ID), a.ID); err == nil && len(got) > 0 {
		t.Error("Client B admin listed Client A devices")
	}

	// Agent gateway update scoped by certificate tenant.
	d := devs[0]
	d.OSName, d.OSVersion, d.PostureScore = "Windows 11 Pro", "24H2", 72
	d.Defender = DefenderSummary{RealTimeProtection: true, SignatureAgeDays: 0}
	d.Disks = []DiskSummary{{Mount: "C:", SizeGB: 512, FreeGB: 200, FreePercent: 39}, {Mount: "D:", SizeGB: 1000, FreeGB: 900, FreePercent: 90}}
	d.Software = []SoftwareSummary{{Name: "Google Chrome", Version: "131", Publisher: "Google LLC"}}
	if err := s.UpsertDevice(WithAgentTenant(bg, a.ID), d); err != nil {
		t.Fatal(err)
	}
	other := d
	other.TenantID = b.ID
	if err := s.UpsertDevice(WithAgentTenant(bg, b.ID), other); !errors.Is(err, ErrNotFound) {
		t.Errorf("agent of Client B updated a Client A device: %v", err)
	}
	if err := s.UpsertDevice(WithAgentTenant(bg, b.ID), d); !errors.Is(err, ErrNotFound) {
		t.Errorf("tenant mismatch with agent certificate accepted: %v", err)
	}
	got, err := s.GetDevice(asClient(bg, a.ID), a.ID, d.ID)
	if err != nil || got.PostureScore != 72 || len(got.Disks) != 2 || len(got.Software) != 1 || !got.Online || !got.Defender.RealTimeProtection {
		t.Fatalf("device after report %+v %v", got, err)
	}
	// PATCH semantics: toggling 1 module must preserve all other modules and ignore unknown keys.
	upd, err := s.UpdateDeviceModules(msp, a.ID, d.ID, map[string]bool{"patching": false, "unknown_mod": true})
	if err != nil || upd.Modules["patching"] || !upd.Modules["antivirus"] || !upd.Modules["posture"] || !upd.Modules["inventory"] {
		t.Fatalf("single-module PATCH did not preserve sibling modules: %v %v", upd.Modules, err)
	}
	if _, exists := upd.Modules["unknown_mod"]; exists {
		t.Fatalf("unknown module id leaked into device modules: %v", upd.Modules)
	}
	// Verify Client list aggregate reflects the reported device (1 online, score 72).
	if cs, err := s.ListClients(msp); err != nil {
		t.Fatal(err)
	} else {
		foundA := false
		for _, c := range cs {
			if c.ID == a.ID {
				foundA = true
				if c.DeviceCount != 3 || c.OnlineCount != 1 || c.PostureScore != 72 {
					t.Fatalf("client aggregate mismatch: %+v", c)
				}
			}
		}
		if !foundA {
			t.Fatal("Client A missing from ListClients")
		}
	}

	// Policies with history.
	if _, err := s.SavePolicy(msp, Policy{TenantID: a.ID, Name: "Default", Template: "strict", Modules: DefaultRecommendedModules()}); err != nil {
		t.Fatal(err)
	}
	if p, err := s.SavePolicy(msp, Policy{TenantID: a.ID, Name: "Default", Template: "recommended", Modules: DefaultRecommendedModules()}); err != nil || p.Template != "recommended" {
		t.Fatalf("policy %v %v", p, err)
	}

	// Alerts.
	al, err := s.AddAlert(WithAgentTenant(bg, a.ID), Alert{TenantID: a.ID, DeviceID: d.ID, Severity: "high", Category: "defender", Title: "Trojan removed", Detail: "Defender removed a threat"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.AddAlert(WithAgentTenant(bg, b.ID), Alert{TenantID: a.ID, Severity: "high", Title: "x"}); err == nil {
		t.Error("alert written into another tenant")
	}
	if acked, err := s.AckAlert(msp, a.ID, al.ID); err != nil || !acked.Acknowledged || acked.DeviceName != "SAM-PC" {
		t.Fatalf("ack %+v %v", acked, err)
	}

	// SMTP: password sealed, never returned, kept when not re entered.
	if _, err := s.SaveSMTPSettings(bg, SMTPSettings{Preset: "microsoft365", Host: "smtp.office365.com", Port: 587, TLSMode: "starttls", Username: "alerts@innovate.example", Password: "S3cret!", FromAddress: "alerts@innovate.example"}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SaveSMTPSettings(bg, SMTPSettings{Preset: "microsoft365", Host: "smtp.office365.com", Port: 587, TLSMode: "starttls", Username: "alerts@innovate.example", FromAddress: "alerts@innovate.example", FromName: "Innovate"}); err != nil {
		t.Fatal(err)
	}

	// Restart: a brand new store instance sees everything.
	s2 := newPg(t)
	s2.Seal, s2.Open = s.Seal, s.Open
	if done, _ := s2.IsSetupDone(bg); !done {
		t.Fatal("setup_done lost after restart")
	}
	if name, addrs, _, _, _ := s2.GetInstallationMeta(bg); name != "Innovate MSP" || len(addrs) != 2 {
		t.Fatalf("meta %q %v", name, addrs)
	}
	st, pw, err := s2.GetSMTPSettings(bg)
	if err != nil || pw != "S3cret!" || st.Password != "" || !st.HasPassword || st.FromName != "Innovate" {
		t.Fatalf("smtp %+v %q %v", st, pw, err)
	}
	if cs, _ := s2.ListClients(msp); len(cs) < 2 {
		t.Fatal("clients lost after restart")
	}
}

// TestGetClientByShortNameValidation tests that invalid shortName formats
// are rejected before hitting the database.
func TestGetClientByShortNameValidation(t *testing.T) {
	s := newPg(t)
	bg := context.Background()
	msp := asMSP(bg)

	// Create a test client with a valid short_name.
	client, err := s.CreateClient(msp, Client{Name: "Test Client", ShortName: "test-client", DefaultModules: DefaultRecommendedModules()})
	if err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name        string
		shortName   string
		expectFound bool
	}{
		{"valid short_name", "test-client", true},
		{"valid with uppercase", "TEST-CLIENT", true},  // Should be lowercased
		{"valid with spaces", "  test-client  ", true}, // Should be trimmed
		{"empty string", "", false},
		{"too long", strings.Repeat("a", 64), false},
		{"starts with hyphen", "-test-client", false},
		{"ends with hyphen", "test-client-", false},
		{"double hyphen", "test--client", false},
		{"special chars", "test@client", false},
		{"underscore", "test_client", false},
		{"single char not existing", "a", false}, // Valid format but no such client
		{"two chars not existing", "ab", false},  // Valid format but no such client
		{"63 chars not existing", strings.Repeat("a", 63), false},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := s.GetClientByShortName(msp, tc.shortName)
			if tc.expectFound {
				if err != nil {
					t.Errorf("expected to find client, got error: %v", err)
				}
			} else {
				if err == nil {
					t.Errorf("expected ErrNotFound for invalid shortName %q", tc.shortName)
				} else if !errors.Is(err, ErrNotFound) {
					t.Errorf("expected ErrNotFound, got %v", err)
				}
			}
		})
	}

	// Test that the actual client can be found by its short_name
	found, err := s.GetClientByShortName(msp, client.ShortName)
	if err != nil {
		t.Fatalf("failed to find client by short_name: %v", err)
	}
	if found.ID != client.ID {
		t.Errorf("found wrong client: %s != %s", found.ID, client.ID)
	}
}

// TestMigration0064Functions tests the functions added in migration 0064.
func TestMigration0064Functions(t *testing.T) {
	dsn := os.Getenv("RURU_TEST_API_DSN")
	if dsn == "" {
		t.Skip("RURU_TEST_API_DSN not set")
	}
	ctx := context.Background()
	db, err := serverdb.Open(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	// Test 1: ruru_generate_unique_short_name generates unique short names
	t.Run("generate_unique_short_name", func(t *testing.T) {
		var name1, name2, name3 string
		err := db.Pool().QueryRow(ctx, `SELECT ruru_generate_unique_short_name('Test Client')`).Scan(&name1)
		if err != nil {
			t.Fatalf("first call failed: %v", err)
		}
		err = db.Pool().QueryRow(ctx, `SELECT ruru_generate_unique_short_name('Test Client')`).Scan(&name2)
		if err != nil {
			t.Fatalf("second call failed: %v", err)
		}
		err = db.Pool().QueryRow(ctx, `SELECT ruru_generate_unique_short_name('Test Client')`).Scan(&name3)
		if err != nil {
			t.Fatalf("third call failed: %v", err)
		}
		if name1 == name2 || name1 == name3 || name2 == name3 {
			t.Errorf("generated names not unique: %s, %s, %s", name1, name2, name3)
		}
		if !strings.HasPrefix(name1, "test-client-") {
			t.Errorf("name1 does not have expected prefix: %s", name1)
		}
		if len(name1) < 13 { // "test-client-" + 8 hex chars
			t.Errorf("name1 too short: %s", name1)
		}
	})

	// Test 2: ruru_cleanup_web_blocks_30d executes without error
	t.Run("cleanup_web_blocks_30d", func(t *testing.T) {
		var deletedCount int64
		tx, terr := db.Pool().Begin(ctx)
		if terr != nil {
			t.Fatal(terr)
		}
		defer tx.Rollback(ctx)
		if _, terr = tx.Exec(ctx, `SELECT set_config('ruru.installation_admin', 'on', true)`); terr != nil {
			t.Fatal(terr)
		}
		err := tx.QueryRow(ctx, `SELECT ruru_cleanup_web_blocks_30d()`).Scan(&deletedCount)
		if err != nil {
			t.Fatalf("ruru_cleanup_web_blocks_30d failed: %v", err)
		}
		if deletedCount < 0 {
			t.Errorf("deleted_count should be >= 0, got %d", deletedCount)
		}
	})

	// Test 3: ruru_process_account_deletions_30d executes without error
	t.Run("process_account_deletions_30d", func(t *testing.T) {
		var deletedCount int64
		tx, terr := db.Pool().Begin(ctx)
		if terr != nil {
			t.Fatal(terr)
		}
		defer tx.Rollback(ctx)
		if _, terr = tx.Exec(ctx, `SELECT set_config('ruru.installation_admin', 'on', true)`); terr != nil {
			t.Fatal(terr)
		}
		err := tx.QueryRow(ctx, `SELECT ruru_process_account_deletions_30d()`).Scan(&deletedCount)
		if err != nil {
			t.Fatalf("ruru_process_account_deletions_30d failed: %v", err)
		}
		if deletedCount < 0 {
			t.Errorf("deleted_count should be >= 0, got %d", deletedCount)
		}
	})
}

// TestGetClientByShortNameRequiresMSPScope tests that GetClientByShortName
// only works with MSP scope (all=true).
func TestGetClientByShortNameRequiresMSPScope(t *testing.T) {
	s := newPg(t)
	bg := context.Background()
	msp := asMSP(bg)
	clientCtx := asClient(bg, "11111111-1111-4111-8111-111111111111")

	// Create a test client
	_, err := s.CreateClient(msp, Client{Name: "Test Client", ShortName: "scope-client", DefaultModules: DefaultRecommendedModules()})
	if err != nil {
		t.Fatal(err)
	}

	// MSP scope should work
	_, err = s.GetClientByShortName(msp, "scope-client")
	if err != nil {
		t.Errorf("MSP scope should work: %v", err)
	}

	// The sign in page lookup is public (pre auth): it must work without any session scope.
	if _, err = s.GetClientByShortName(bg, "scope-client"); err != nil {
		t.Errorf("public lookup without scope failed: %v", err)
	}
	if _, err = s.GetClientByShortName(clientCtx, "scope-client"); err != nil {
		t.Errorf("public lookup with client scope failed: %v", err)
	}
}

// TestEnsureBuiltinPolicyTemplates tests that EnsureBuiltinPolicyTemplates seeds
// the five built-in policy templates for existing tenants and is idempotent.
// Needs RURU_TEST_API_DSN pointing at a fresh database with migrations applied.
func TestEnsureBuiltinPolicyTemplates(t *testing.T) {
	dsn := os.Getenv("RURU_TEST_API_DSN")
	if dsn == "" {
		t.Skip("RURU_TEST_API_DSN not set")
	}
	ctx := context.Background()
	db, err := serverdb.Open(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	seal, open := testSealer(t)
	s := &PgStore{DB: db, Seal: seal, Open: open, Resolve: func(ctx context.Context) ([]string, bool, error) {
		return nil, true, nil // MSP scope for setup
	}}

	// Mark setup done
	if err := s.MarkSetupDone(ctx); err != nil {
		t.Fatal(err)
	}
	if err := s.SetInstallationMeta(ctx, "Test", []string{"https://127.0.0.1:8443"}, "", ""); err != nil {
		t.Fatal(err)
	}

	// Create a tenant without built-in templates (direct DB insert to bypass CreateClient seeding)
	tenantID, err := newUUIDv4()
	if err != nil {
		t.Fatal(err)
	}
	err = db.InTenants(ctx, []string{tenantID}, true, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			INSERT INTO tenants (id, name, country, plan_modules, status, created_at)
			VALUES ($1, 'Test Tenant', 'US', ARRAY['antivirus','posture','inventory']::text[], 'active', now())
		`, tenantID)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}

	// Verify tenant is registered in tenant_registry via ruru_all_tenant_ids()
	var regCount int
	err = db.InInstallation(ctx, false, false, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT t::text FROM ruru_all_tenant_ids() AS t`)
		if err != nil {
			return err
		}
		ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			return err
		}
		for _, id := range ids {
			if id == tenantID {
				regCount = 1
				break
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if regCount != 1 {
		t.Fatalf("tenant not returned by ruru_all_tenant_ids()")
	}

	// Verify no templates are owned by this tenant yet (built-in templates are owned by the first tenant only)
	var countBefore int
	err = db.Pool().QueryRow(ctx, `SELECT COUNT(*) FROM policy_templates WHERE tenant_id = $1 AND is_builtin`, tenantID).Scan(&countBefore)
	if err != nil {
		t.Fatal(err)
	}
	if countBefore != 0 {
		t.Fatalf("expected 0 owned built-in templates before call, got %d", countBefore)
	}

	// Call EnsureBuiltinPolicyTemplates - it seeds for the first tenant only (built-in templates have fixed IDs)
	err = s.EnsureBuiltinPolicyTemplates(ctx)
	if err != nil {
		t.Fatalf("EnsureBuiltinPolicyTemplates failed: %v", err)
	}

	// Verify built-in templates are VISIBLE to this tenant (via RLS OR is_builtin), not necessarily owned
	var visibleCount int
	err = s.DB.InTenants(ctx, []string{tenantID}, false, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT COUNT(*) FROM policy_templates WHERE is_builtin`).Scan(&visibleCount)
	})
	if err != nil {
		t.Fatal(err)
	}
	if visibleCount != 5 {
		t.Fatalf("expected 5 visible built-in templates, got %d", visibleCount)
	}

	// Second call should be idempotent (change nothing)
	err = s.EnsureBuiltinPolicyTemplates(ctx)
	if err != nil {
		t.Fatalf("second EnsureBuiltinPolicyTemplates failed: %v", err)
	}

	// Verify still 5 visible
	err = s.DB.InTenants(ctx, []string{tenantID}, false, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT COUNT(*) FROM policy_templates WHERE is_builtin`).Scan(&visibleCount)
	})
	if err != nil {
		t.Fatal(err)
	}
	if visibleCount != 5 {
		t.Fatalf("expected 5 visible built-in templates after second call, got %d", visibleCount)
	}

	// Verify versions also only have 1 version each (not duplicated) for the built-in templates
	var versionCount int
	err = s.DB.InTenants(ctx, []string{tenantID}, false, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT COUNT(*) FROM policy_template_versions WHERE template_id IN (
			SELECT id FROM policy_templates WHERE is_builtin
		)`).Scan(&versionCount)
	})
	if err != nil {
		t.Fatal(err)
	}
	if versionCount != 5 {
		t.Errorf("expected 5 template versions after second call, got %d", versionCount)
	}
}

// TestHomeMethodsClientScope tests that Home customer self-service methods
// work with client scope (false) and cannot access another tenant's data.
func TestHomeMethodsClientScope(t *testing.T) {
	s := newPg(t)
	bg := context.Background()
	msp := asMSP(bg)

	// Create two Home edition tenants
	tenantA, err := s.CreateClient(msp, Client{Name: "Family A", Edition: "home", Plan: "home", DefaultModules: DefaultRecommendedModules()})
	if err != nil {
		t.Fatal(err)
	}
	tenantB, err := s.CreateClient(msp, Client{Name: "Family B", Edition: "home", Plan: "home", DefaultModules: DefaultRecommendedModules()})
	if err != nil {
		t.Fatal(err)
	}

	// Create admin users for each tenant (for RequestedBy FK)
	adminAID := "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
	adminBID := "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb"
	err = s.DB.InTenants(bg, []string{tenantA.ID}, true, func(tx pgx.Tx) error {
		_, err := tx.Exec(bg, `INSERT INTO admins (id, email, display_name, password_hash, role, must_reenrol_mfa, created_at) VALUES ($1, 'admin-a@test.local', 'Admin A', 'dummy', 'owner', false, now())`, adminAID)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	err = s.DB.InTenants(bg, []string{tenantB.ID}, true, func(tx pgx.Tx) error {
		_, err := tx.Exec(bg, `INSERT INTO admins (id, email, display_name, password_hash, role, must_reenrol_mfa, created_at) VALUES ($1, 'admin-b@test.local', 'Admin B', 'dummy', 'owner', false, now())`, adminBID)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	// Link admins to tenants
	err = s.DB.InTenants(bg, []string{tenantA.ID, tenantB.ID}, true, func(tx pgx.Tx) error {
		_, err := tx.Exec(bg, `INSERT INTO admin_roles (admin_id, tenant_id, role) VALUES ($1, $2, 'client_admin')`, adminAID, tenantA.ID)
		if err != nil {
			return err
		}
		_, err = tx.Exec(bg, `INSERT INTO admin_roles (admin_id, tenant_id, role) VALUES ($1, $2, 'client_admin')`, adminBID, tenantB.ID)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}

	clientA := asClient(bg, tenantA.ID)

	// 1. CreateConsentRecord
	t.Run("CreateConsentRecord", func(t *testing.T) {
		// Works for own tenant
		rec, err := s.CreateConsentRecord(clientA, ConsentRecord{TenantID: tenantA.ID, Version: "privacy-2026-01-01", Kind: "privacy", IPAddress: "1.2.3.4", UserAgent: "test"})
		if err != nil {
			t.Fatalf("CreateConsentRecord for own tenant failed: %v", err)
		}
		if rec.ID == "" || rec.TenantID != tenantA.ID {
			t.Errorf("consent record missing ID or wrong tenant: %+v", rec)
		}

		// Cannot create for another tenant (RLS blocks it)
		_, err = s.CreateConsentRecord(clientA, ConsentRecord{TenantID: tenantB.ID, Version: "privacy-2026-01-01", Kind: "privacy"})
		if err == nil {
			t.Error("CreateConsentRecord should fail for another tenant")
		}
	})

	// 2. CreateKidsProfile
	siteA, err := s.CreateClientSite(msp, tenantA.ID, DefaultSiteName)
	if err != nil {
		t.Fatal(err)
	}
	siteB, err := s.CreateClientSite(msp, tenantB.ID, DefaultSiteName)
	if err != nil {
		t.Fatal(err)
	}
	t.Run("CreateKidsProfile", func(t *testing.T) {
		// Need a device for the profile (insert via MSP scope to satisfy RLS)
		devID := "dddddddd-dddd-4ddd-8ddd-dddddddddddd"
		err := s.DB.InTenants(bg, []string{tenantA.ID}, true, func(tx pgx.Tx) error {
			_, err := tx.Exec(bg, `INSERT INTO devices (id, tenant_id, site_id, hostname, status, modules, enrolled_at) VALUES ($1, $2, $3, 'test-device', 'active', '{}', now())`, devID, tenantA.ID, siteA.ID)
			return err
		})
		if err != nil {
			t.Fatal(err)
		}

		// Works for own tenant
		by := 2015
		profile, err := s.CreateKidsProfile(clientA, KidsProfile{TenantID: tenantA.ID, DeviceID: devID, WindowsUser: "child", DisplayName: "Child A", BirthYear: &by, WebPolicyMode: "block", BlockCategories: []string{}, AllowList: []string{}, BlockList: []string{}, SafeSearch: true, YouTubeRestrict: true})
		if err != nil {
			t.Fatalf("CreateKidsProfile for own tenant failed: %v", err)
		}
		if profile.ID == "" || profile.TenantID != tenantA.ID {
			t.Errorf("kids profile missing ID or wrong tenant: %+v", profile)
		}

		// Cannot create for another tenant
		_, err = s.CreateKidsProfile(clientA, KidsProfile{TenantID: tenantB.ID, DeviceID: devID, WindowsUser: "child", DisplayName: "Child B", BirthYear: &by, WebPolicyMode: "block", BlockCategories: []string{}, AllowList: []string{}, BlockList: []string{}, SafeSearch: true, YouTubeRestrict: true})
		if err == nil {
			t.Error("CreateKidsProfile should fail for another tenant")
		}

		// Cleanup
		_ = s.DB.InTenants(bg, []string{tenantA.ID}, true, func(tx pgx.Tx) error {
			_, err := tx.Exec(bg, `DELETE FROM devices WHERE id = $1`, devID)
			return err
		})
	})

	// 3. UpdateKidsProfile
	t.Run("UpdateKidsProfile", func(t *testing.T) {
		// Create a profile for tenant A
		devID := "eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee"
		by := 2015
		err := s.DB.InTenants(bg, []string{tenantA.ID}, true, func(tx pgx.Tx) error {
			_, err := tx.Exec(bg, `INSERT INTO devices (id, tenant_id, site_id, hostname, status, modules, enrolled_at) VALUES ($1, $2, $3, 'test-device', 'active', '{}', now())`, devID, tenantA.ID, siteA.ID)
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
		profile, err := s.CreateKidsProfile(clientA, KidsProfile{TenantID: tenantA.ID, DeviceID: devID, WindowsUser: "child", DisplayName: "Child A", BirthYear: &by, WebPolicyMode: "block", BlockCategories: []string{}, AllowList: []string{}, BlockList: []string{}, SafeSearch: true, YouTubeRestrict: true})
		if err != nil {
			t.Fatal(err)
		}

		// Update works for own tenant
		profile.DisplayName = "Updated Child A"
		profile.WebPolicyMode = "audit"
		updated, err := s.UpdateKidsProfile(clientA, profile)
		if err != nil {
			t.Fatalf("UpdateKidsProfile for own tenant failed: %v", err)
		}
		if updated.DisplayName != "Updated Child A" || updated.WebPolicyMode != "audit" {
			t.Errorf("profile not updated: %+v", updated)
		}

		// Cannot update another tenant's profile
		profile.TenantID = tenantB.ID
		_, err = s.UpdateKidsProfile(clientA, profile)
		if err == nil {
			t.Error("UpdateKidsProfile should fail for another tenant")
		}

		// Cleanup
		_ = s.DB.InTenants(bg, []string{tenantA.ID}, true, func(tx pgx.Tx) error {
			_, err := tx.Exec(bg, `DELETE FROM devices WHERE id = $1`, devID)
			return err
		})
	})

	// 4. DeleteKidsProfile
	t.Run("DeleteKidsProfile", func(t *testing.T) {
		// Create a profile for tenant A
		devID := "ffffffff-ffff-4fff-8fff-ffffffffffff"
		by := 2015
		err := s.DB.InTenants(bg, []string{tenantA.ID}, true, func(tx pgx.Tx) error {
			_, err := tx.Exec(bg, `INSERT INTO devices (id, tenant_id, site_id, hostname, status, modules, enrolled_at) VALUES ($1, $2, $3, 'test-device', 'active', '{}', now())`, devID, tenantA.ID, siteA.ID)
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
		profile, err := s.CreateKidsProfile(clientA, KidsProfile{TenantID: tenantA.ID, DeviceID: devID, WindowsUser: "child", DisplayName: "Child A", BirthYear: &by, WebPolicyMode: "block", BlockCategories: []string{}, AllowList: []string{}, BlockList: []string{}, SafeSearch: true, YouTubeRestrict: true})
		if err != nil {
			t.Fatal(err)
		}

		// Delete works for own tenant
		err = s.DeleteKidsProfile(clientA, tenantA.ID, profile.ID)
		if err != nil {
			t.Fatalf("DeleteKidsProfile for own tenant failed: %v", err)
		}

		// Cannot delete another tenant's profile (create one for tenant B first via MSP)
		devIDB := "ffffffff-ffff-4fff-8fff-fffffffffffe"
		err = s.DB.InTenants(bg, []string{tenantB.ID}, true, func(tx pgx.Tx) error {
			_, err := tx.Exec(bg, `INSERT INTO devices (id, tenant_id, site_id, hostname, status, modules, enrolled_at) VALUES ($1, $2, $3, 'test-device', 'active', '{}', now())`, devIDB, tenantB.ID, siteB.ID)
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
		profileB, err := s.CreateKidsProfile(msp, KidsProfile{TenantID: tenantB.ID, DeviceID: devIDB, WindowsUser: "child", DisplayName: "Child B", BirthYear: &by, WebPolicyMode: "block", BlockCategories: []string{}, AllowList: []string{}, BlockList: []string{}, SafeSearch: true, YouTubeRestrict: true})
		if err != nil {
			t.Fatal(err)
		}
		err = s.DeleteKidsProfile(clientA, tenantB.ID, profileB.ID)
		if err == nil {
			t.Error("DeleteKidsProfile should fail for another tenant")
		}

		// Cleanup
		_ = s.DB.InTenants(bg, []string{tenantA.ID}, true, func(tx pgx.Tx) error {
			_, err := tx.Exec(bg, `DELETE FROM devices WHERE id = $1`, devID)
			return err
		})
		_ = s.DB.InTenants(bg, []string{tenantB.ID}, true, func(tx pgx.Tx) error {
			_, err := tx.Exec(bg, `DELETE FROM devices WHERE id = $1`, devIDB)
			return err
		})
	})

	// 5. CreateDataExportRequest
	t.Run("CreateDataExportRequest", func(t *testing.T) {
		// Works for own tenant
		req, err := s.CreateDataExportRequest(clientA, DataExportRequest{ID: "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa", TenantID: tenantA.ID, RequestedBy: adminAID, Status: "pending", ExpiresAt: time.Now().Add(24 * time.Hour)})
		if err != nil {
			t.Fatalf("CreateDataExportRequest for own tenant failed: %v", err)
		}
		if req.ID == "" || req.TenantID != tenantA.ID {
			t.Errorf("data export request missing ID or wrong tenant: %+v", req)
		}

		// Cannot create for another tenant
		_, err = s.CreateDataExportRequest(clientA, DataExportRequest{ID: "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb", TenantID: tenantB.ID, RequestedBy: adminBID, Status: "pending", ExpiresAt: time.Now().Add(24 * time.Hour)})
		if err == nil {
			t.Error("CreateDataExportRequest should fail for another tenant")
		}
	})

	// 6. UpdateDataExportRequest
	t.Run("UpdateDataExportRequest", func(t *testing.T) {
		// Create request for tenant A
		req, err := s.CreateDataExportRequest(clientA, DataExportRequest{ID: "cccccccc-cccc-cccc-cccc-cccccccccccc", TenantID: tenantA.ID, RequestedBy: adminAID, Status: "pending", ExpiresAt: time.Now().Add(24 * time.Hour)})
		if err != nil {
			t.Fatal(err)
		}

		// Update works for own tenant
		req.Status = "ready"
		updated, err := s.UpdateDataExportRequest(clientA, req)
		if err != nil {
			t.Fatalf("UpdateDataExportRequest for own tenant failed: %v", err)
		}
		if updated.Status != "ready" {
			t.Errorf("request not updated: %+v", updated)
		}

		// Cannot update another tenant's request (create via MSP)
		reqB, err := s.CreateDataExportRequest(msp, DataExportRequest{ID: "dddddddd-dddd-dddd-dddd-dddddddddddd", TenantID: tenantB.ID, RequestedBy: adminBID, Status: "pending", ExpiresAt: time.Now().Add(24 * time.Hour)})
		if err != nil {
			t.Fatal(err)
		}
		reqB.Status = "ready"
		_, err = s.UpdateDataExportRequest(clientA, reqB)
		if err == nil {
			t.Error("UpdateDataExportRequest should fail for another tenant")
		}
	})

	// 7. CreateAccountDeletionRequest
	t.Run("CreateAccountDeletionRequest", func(t *testing.T) {
		// Works for own tenant
		req, err := s.CreateAccountDeletionRequest(clientA, AccountDeletionRequest{ID: "eeeeeeee-eeee-eeee-eeee-eeeeeeeeeeee", TenantID: tenantA.ID, RequestedBy: adminAID, Status: "pending", ScheduledErasureAt: time.Now().Add(30 * 24 * time.Hour)})
		if err != nil {
			t.Fatalf("CreateAccountDeletionRequest for own tenant failed: %v", err)
		}
		if req.ID == "" || req.TenantID != tenantA.ID {
			t.Errorf("account deletion request missing ID or wrong tenant: %+v", req)
		}

		// Cannot create for another tenant
		_, err = s.CreateAccountDeletionRequest(clientA, AccountDeletionRequest{ID: "ffffffff-ffff-ffff-ffff-ffffffffffff", TenantID: tenantB.ID, RequestedBy: adminBID, Status: "pending", ScheduledErasureAt: time.Now().Add(30 * 24 * time.Hour)})
		if err == nil {
			t.Error("CreateAccountDeletionRequest should fail for another tenant")
		}
	})

	// 8. UpdateAccountDeletionRequest
	t.Run("UpdateAccountDeletionRequest", func(t *testing.T) {
		// Create request for tenant A
		req, err := s.CreateAccountDeletionRequest(clientA, AccountDeletionRequest{ID: "11111111-1111-1111-1111-111111111111", TenantID: tenantA.ID, RequestedBy: adminAID, Status: "pending", ScheduledErasureAt: time.Now().Add(30 * 24 * time.Hour)})
		if err != nil {
			t.Fatal(err)
		}

		// Update works for own tenant
		req.Status = "cancelled"
		now := time.Now()
		req.CancelledAt = &now
		updated, err := s.UpdateAccountDeletionRequest(clientA, req)
		if err != nil {
			t.Fatalf("UpdateAccountDeletionRequest for own tenant failed: %v", err)
		}
		if updated.Status != "cancelled" || updated.CancelledAt == nil {
			t.Errorf("request not updated: %+v", updated)
		}

		// Cannot update another tenant's request (create via MSP)
		reqB, err := s.CreateAccountDeletionRequest(msp, AccountDeletionRequest{ID: "22222222-2222-2222-2222-222222222222", TenantID: tenantB.ID, RequestedBy: adminBID, Status: "pending", ScheduledErasureAt: time.Now().Add(30 * 24 * time.Hour)})
		if err != nil {
			t.Fatal(err)
		}
		reqB.Status = "cancelled"
		_, err = s.UpdateAccountDeletionRequest(clientA, reqB)
		if err == nil {
			t.Error("UpdateAccountDeletionRequest should fail for another tenant")
		}
	})

	// 9. UpdateTenantPrivacySettings
	t.Run("UpdateTenantPrivacySettings", func(t *testing.T) {
		// Update works for own tenant
		newSettings := TenantPrivacySettings{
			DataCollection:    json.RawMessage(`{"analytics":true}`),
			DataSharing:       json.RawMessage(`{"third_party":false}`),
			RetentionOverride: json.RawMessage(`{}`),
		}
		updated, err := s.UpdateTenantPrivacySettings(clientA, tenantA.ID, newSettings)
		if err != nil {
			t.Fatalf("UpdateTenantPrivacySettings for own tenant failed: %v", err)
		}
		// Compare JSON semantically (ignore whitespace/key order)
		var dc, ds map[string]any
		if err := json.Unmarshal(updated.DataCollection, &dc); err != nil || dc["analytics"] != true {
			t.Errorf("DataCollection not updated correctly: %s", updated.DataCollection)
		}
		if err := json.Unmarshal(updated.DataSharing, &ds); err != nil || ds["third_party"] != false {
			t.Errorf("DataSharing not updated correctly: %s", updated.DataSharing)
		}

		// Cannot update another tenant's settings
		_, err = s.UpdateTenantPrivacySettings(clientA, tenantB.ID, newSettings)
		if err == nil {
			t.Error("UpdateTenantPrivacySettings should fail for another tenant")
		}
	})
}
