// SPDX-License-Identifier: AGPL-3.0-only
package api

import (
	"context"
	"testing"
	"time"

	serverenroll "github.com/ruru-security/ruru/internal/server/enroll"
)

// TestPgFirewallSchemaMatchesCode runs the firewall store methods against the real
// migrated PostgreSQL schema. The live Firewall page returned 500 because the code
// selected created_by_id, which the table did not have.
func TestPgFirewallSchemaMatchesCode(t *testing.T) {
	s := newPg(t)
	bg := context.Background()
	msp := asMSP(bg)
	c, err := s.CreateClient(msp, Client{Name: "Firewall Client", DefaultModules: DefaultRecommendedModules()})
	if err != nil {
		t.Fatal(err)
	}
	ctx := asClient(bg, c.ID)
	devID, err := newUUIDv4()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	if err := s.CreateDevice(ctx, serverenroll.NewDevice{
		TenantID: c.ID, DeviceID: devID, Status: "active", Serial: "fw-test-serial-0001",
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), Hostname: "fw-test",
	}); err != nil {
		t.Fatalf("CreateDevice: %v", err)
	}

	profs, err := s.ListFirewallProfiles(ctx, c.ID, devID, 50, 0)
	if err != nil || len(profs) != 0 {
		t.Fatalf("ListFirewallProfiles empty: %v %v", profs, err)
	}
	rules, err := s.ListFirewallRules(ctx, c.ID, devID, 50, 0)
	if err != nil || len(rules) != 0 {
		t.Fatalf("ListFirewallRules empty: %v %v", rules, err)
	}

	pid, _ := newUUIDv4()
	if _, err := s.UpsertFirewallProfile(ctx, FirewallProfileRecord{
		ProfileID: pid, ClientID: c.ID, DeviceID: devID, Profile: "domain", Enabled: true,
		DefaultInbound: "block", DefaultOutbound: "allow", RuruManaged: true,
		CreatedBy: "test", CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("UpsertFirewallProfile: %v", err)
	}
	rid, _ := newUUIDv4()
	if _, err := s.CreateFirewallRule(ctx, FirewallRuleRecord{
		ID: rid, ClientID: c.ID, DeviceID: devID, Profile: "domain", Direction: "inbound", Action: "block",
		Name: "block test", Protocol: "tcp", LocalPort: "9999", Enabled: true, RuruOwned: true,
		CreatedBy: "test", CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("CreateFirewallRule: %v", err)
	}
	profs, err = s.ListFirewallProfiles(ctx, c.ID, devID, 50, 0)
	if err != nil || len(profs) != 1 {
		t.Fatalf("ListFirewallProfiles: %v %v", profs, err)
	}
	rules, err = s.ListFirewallRules(ctx, c.ID, devID, 50, 0)
	if err != nil || len(rules) != 1 {
		t.Fatalf("ListFirewallRules: %v %v", rules, err)
	}
}
