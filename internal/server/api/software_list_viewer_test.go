// SPDX-License-Identifier: AGPL-3.0-only
package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/ruru-security/ruru/internal/server/auth"
)

// TestViewerListsSoftwareCatalogue200 verifies that a viewer (read-only role)
// gets HTTP 200 listing a Client's allowed software catalogue entries.
//
// GET /api/v1/clients/{clientID}/software-catalogue (router.go:1068) is mounted
// behind withClient, which a viewer assigned to the client passes, and
// handleListClientSoftwareCatalogue performs no role check before reading the
// store, so the viewer receives 200 with the Client's entries.
//
// The test fails if a viewer rejection is added to the list handler (for
// example mirroring the RoleViewer check in handleAddClientSoftwareCatalogueEntry),
// because a read-only admin must be able to see the Client's allowed software
// catalogue. Viewer writes to the catalogue remain forbidden and are covered by
// TestViewerCannotAddSoftwareCatalogueEntry.
func TestViewerListsSoftwareCatalogue200(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 26, 9, 0, 0, 0, time.UTC)
	store := NewMemStore()

	clientA, err := store.CreateClient(ctx, Client{Name: "Viewer Client Ltd"})
	if err != nil {
		t.Fatalf("create client: %v", err)
	}

	sha256 := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

	catEntry := SoftwareCatalogueEntry{
		TenantID:        "", // installation-scoped
		PackageID:       "Test.ViewerListPackage",
		Source:          "winget",
		Version:         "1.0.0",
		InstallerSHA256: sha256,
		DisplayName:     "Test Viewer List Package",
		IsEnabled:       true,
		CreatedBy:       "owner",
		CreatedAt:       now,
		UpdatedAt:       now,
	}
	created, err := store.CreateSoftwareCatalogueEntry(ctx, catEntry, "owner")
	if err != nil {
		t.Fatalf("create catalogue entry: %v", err)
	}

	if _, err := store.AddClientSoftwareCatalogueEntry(ctx, clientA.ID, created.ID, "owner"); err != nil {
		t.Fatalf("add catalogue entry to client: %v", err)
	}

	viewer := &auth.Admin{
		ID:          "viewer-sw-list",
		Role:        auth.RoleViewer,
		TenantIDs:   []string{clientA.ID},
		TenantRoles: map[string]auth.Role{clientA.ID: auth.RoleViewer},
	}
	srv := &Server{deps: Dependencies{Store: store}}

	req := httptest.NewRequest(http.MethodGet, "/api/v1/clients/"+clientA.ID+"/software-catalogue", nil)
	req.SetPathValue("clientID", clientA.ID)
	req = req.WithContext(auth.WithPrincipal(req.Context(), &auth.Session{ID: "sess-sw-list-viewer"}, viewer))
	rec := httptest.NewRecorder()
	srv.handleListClientSoftwareCatalogue(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("viewer list software catalogue = %d, want 200: %s", rec.Code, rec.Body.String())
	}

	var body struct {
		Entries []struct {
			CatalogueID string `json:"catalogue_id"`
		} `json:"entries"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("viewer list software catalogue body not valid JSON: %v", err)
	}
	found := false
	for _, e := range body.Entries {
		if e.CatalogueID == created.ID {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("viewer list software catalogue entries = %v, want entry %q present", body.Entries, created.ID)
	}
}
