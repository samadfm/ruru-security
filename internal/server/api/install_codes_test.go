// SPDX-License-Identifier: AGPL-3.0-only
package api

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestGenerateAndNormalizeInstallCode(t *testing.T) {
	seen := make(map[string]struct{}, 64)
	for i := 0; i < 64; i++ {
		code, err := GenerateInstallCode()
		if err != nil {
			t.Fatalf("GenerateInstallCode: %v", err)
		}
		if len(code) != InstallCodeLength {
			t.Fatalf("code length = %d, want %d (%q)", len(code), InstallCodeLength, code)
		}
		if _, dup := seen[code]; dup {
			t.Fatalf("duplicate 60-bit code generated: %q", code)
		}
		seen[code] = struct{}{}
		norm, ok := NormalizeInstallCode(code[:4] + "-" + strings.ToLower(code[4:8]) + " " + code[8:])
		if !ok || norm != code {
			t.Fatalf("NormalizeInstallCode failed: got (%q, %v), want (%q, true)", norm, ok, code)
		}
	}
	// Crockford ambiguous letters map cleanly (I/L->1, O->0).
	if norm, ok := NormalizeInstallCode("oi1l-0000-abcd"); !ok || norm != "01110000ABCD" {
		t.Fatalf("Crockford mapping = (%q, %v), want (01110000ABCD, true)", norm, ok)
	}
	// Invalid length or character rejected.
	for _, bad := range []string{"", "SHORT", "1234567890123", "UUUUUUUUUUUU", "1234!5678901"} {
		if _, ok := NormalizeInstallCode(bad); ok {
			t.Errorf("NormalizeInstallCode(%q) unexpectedly succeeded", bad)
		}
	}
}

func TestMemStoreInstallShortCodeMultiUseRevokeAndExpiry(t *testing.T) {
	ctx := context.Background()
	store := NewMemStore()
	c, err := store.CreateClient(ctx, Client{Name: "Acme Ltd"})
	if err != nil {
		t.Fatal(err)
	}
	_, tok, err := store.CreateToken(ctx, c.ID, "Office PCs", 2, 24*time.Hour, false)
	if err != nil {
		t.Fatal(err)
	}
	code, rec, err := store.CreateInstallShortCode(ctx, c.ID, tok.ID, InstallCodeKindWindows, 24*time.Hour, "")
	if err != nil {
		t.Fatal(err)
	}
	if rec.MaxUses != 2 || rec.Kind != InstallCodeKindWindows {
		t.Fatalf("unexpected short code record: %+v", rec)
	}

	h := HashInstallCode(code)
	now := time.Now().UTC()

	// Redemption 1 succeeds and consumes 1 use of parent token, minting a 1-use child token.
	r1, err := store.RedeemInstallShortCode(ctx, h, now)
	if err != nil || r1.TenantID != c.ID || r1.ChildTokenPlain == "" {
		t.Fatalf("redemption 1 failed: %+v err=%v", r1, err)
	}
	// Redemption 2 succeeds (2 of 2).
	r2, err := store.RedeemInstallShortCode(ctx, h, now)
	if err != nil || r2.ChildTokenPlain == "" || r2.ChildTokenPlain == r1.ChildTokenPlain {
		t.Fatalf("redemption 2 failed: %+v err=%v", r2, err)
	}
	// Redemption 3 fails (parent token exhausted).
	if _, err := store.RedeemInstallShortCode(ctx, h, now); err == nil {
		t.Fatal("redemption 3 succeeded after max_uses=2 exhausted")
	}

	// Revoking the parent token kills its short code immediately.
	_, tok2, err := store.CreateToken(ctx, c.ID, "Revoke Test", 10, 24*time.Hour, false)
	if err != nil {
		t.Fatal(err)
	}
	code2, _, err := store.CreateInstallShortCode(ctx, c.ID, tok2.ID, InstallCodeKindWindows, 24*time.Hour, "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.RevokeToken(ctx, c.ID, tok2.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := store.RedeemInstallShortCode(ctx, HashInstallCode(code2), now); err == nil {
		t.Fatal("revoked parent token short code still redeemed")
	}

	// Expired short code fails even if parent token has remaining lifetime.
	_, tok3, err := store.CreateToken(ctx, c.ID, "Linux Short", 5, 24*time.Hour, false)
	if err != nil {
		t.Fatal(err)
	}
	code3, _, err := store.CreateInstallShortCode(ctx, c.ID, tok3.ID, InstallCodeKindLinux, InstallCodeLinuxTTL, "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.RedeemInstallShortCode(ctx, HashInstallCode(code3), now.Add(16*time.Minute)); err == nil {
		t.Fatal("expired Linux short code redeemed after 15m TTL")
	}
}

func TestInstallCodeLimiterPerIPBlockAndGlobalAlert(t *testing.T) {
	now := time.Date(2026, 12, 7, 9, 0, 0, 0, time.UTC)
	lim := NewInstallCodeLimiter(func() time.Time { return now })

	// 9 failures from 10.0.0.1 are allowed; the 10th blocks 10.0.0.1 for 1 hour.
	for i := 1; i <= 9; i++ {
		if !lim.Allow("10.0.0.1") {
			t.Fatalf("IP blocked early at failure %d", i)
		}
		blocked, alert := lim.RecordFailure("10.0.0.1")
		if blocked || alert {
			t.Fatalf("failure %d: blocked=%v alert=%v, want false/false", i, blocked, alert)
		}
	}
	blocked, alert := lim.RecordFailure("10.0.0.1")
	if !blocked || alert {
		t.Fatalf("10th failure: blocked=%v alert=%v, want true/false", blocked, alert)
	}
	if lim.Allow("10.0.0.1") {
		t.Fatal("10.0.0.1 should be blocked after 10 failures")
	}
	// Another IP is NOT blocked (no global burn DoS).
	if !lim.Allow("10.0.0.2") {
		t.Fatal("unrelated IP 10.0.0.2 was blocked")
	}

	// After 1 hour, 10.0.0.1 is unblocked.
	now = now.Add(time.Hour)
	if !lim.Allow("10.0.0.1") {
		t.Fatal("10.0.0.1 should unblock after 1 hour")
	}

	// More than 500 failed lookups across IPs in 1 hour triggers exactly 1 global alert.
	alertsRaised := 0
	for i := 0; i < 510; i++ {
		ip := "10.1." + string(rune('0'+(i/250))) + "." + string(rune('0'+(i%10)))
		_, raise := lim.RecordFailure(ip)
		if raise {
			alertsRaised++
		}
	}
	if alertsRaised != 1 {
		t.Fatalf("global alerts raised = %d, want 1", alertsRaised)
	}
}

func TestMigration0011InstallShortCodesRLSAndFK(t *testing.T) {
	p := filepath.Join("..", "..", "..", "server", "migrations", "0011_b045_install_short_codes.sql")
	raw, err := os.ReadFile(p)
	if err != nil {
		t.Fatalf("read migration 0011: %v", err)
	}
	sql := string(raw)
	for _, want := range []string{
		"CREATE TABLE install_short_codes",
		"code_hash",
		"FOREIGN KEY (token_id, tenant_id) REFERENCES enrollment_tokens (id, tenant_id)",
		"ENABLE ROW LEVEL SECURITY",
		"FORCE ROW LEVEL SECURITY",
		"CREATE POLICY ruru_tenant_isolation ON install_short_codes",
		"GRANT SELECT, INSERT, UPDATE, DELETE ON install_short_codes TO ruru_app",
	} {
		if !strings.Contains(sql, want) {
			t.Fatalf("migration 0011 missing %q", want)
		}
	}
}
