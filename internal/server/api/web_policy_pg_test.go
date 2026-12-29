// SPDX-License-Identifier: AGPL-3.0-only
package api

import (
	"context"
	"errors"
	"testing"
	"time"
)

// TestPgWebFilteringSchemaMatchesCode runs the web filtering store methods against
// the real migrated PostgreSQL schema. The in memory store hid a 500 on the live
// install because web_policies had no client_id column.
func TestPgWebFilteringSchemaMatchesCode(t *testing.T) {
	s := newPg(t)
	bg := context.Background()
	msp := asMSP(bg)
	c, err := s.CreateClient(msp, Client{Name: "Web Filter Client", DefaultModules: DefaultRecommendedModules()})
	if err != nil {
		t.Fatal(err)
	}
	ctx := asClient(bg, c.ID)

	if _, err := s.GetWebPolicy(ctx, c.ID, ""); !errors.Is(err, ErrNotFound) {
		t.Fatalf("GetWebPolicy on empty client: want ErrNotFound, got %v", err)
	}
	if _, err := s.ListWebAccessRequests(ctx, c.ID, "", time.Now(), 50, 0); err != nil {
		t.Fatalf("ListWebAccessRequests: %v", err)
	}
	if _, err := s.ListWebPolicies(ctx, c.ID); err != nil {
		t.Fatalf("ListWebPolicies empty: %v", err)
	}

	rec := WebPolicy{
		ClientID: c.ID, Scope: "client", Mode: "audit",
		Feeds: []string{}, BlockList: []string{"bad.example"}, AllowList: []string{},
		Categories: map[string]bool{}, UpdatedBy: "test",
	}
	saved, err := s.UpsertWebPolicy(ctx, rec)
	if err != nil {
		t.Fatalf("UpsertWebPolicy insert: %v", err)
	}
	if saved.ClientID != c.ID || saved.Scope != "client" || saved.Version != 1 {
		t.Fatalf("unexpected saved policy: %+v", saved)
	}
	got, err := s.GetWebPolicy(ctx, c.ID, "")
	if err != nil || got.Mode != "audit" {
		t.Fatalf("GetWebPolicy after insert: %+v err=%v", got, err)
	}

	got.Mode = "block"
	got.UpdatedBy = "test"
	upd, err := s.UpsertWebPolicy(ctx, got)
	if err != nil || upd.Version != 2 {
		t.Fatalf("UpsertWebPolicy update: %+v err=%v", upd, err)
	}
	list, err := s.ListWebPolicies(ctx, c.ID)
	if err != nil || len(list) != 1 {
		t.Fatalf("ListWebPolicies: want exactly 1 row (no duplicate client policy), got %d err=%v", len(list), err)
	}
	// A stale version must be refused.
	stale := upd
	stale.Version = 1
	if _, err := s.UpsertWebPolicy(ctx, stale); err == nil {
		t.Fatal("stale version update must be refused")
	}
}
