// SPDX-License-Identifier: AGPL-3.0-only
package api

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/ruru-security/ruru/internal/server/auth"
)

// TestSoftwareCatalogueGetEntryNotFoundReturns404 verifies that an
// authenticated Owner who GETs a software catalogue entry ID that does not
// exist receives HTTP 404 from handleGetSoftwareCatalogueEntry
// (router.go:1063, GET /api/v1/software-catalogue/{entryID}).
//
// The handler returns 404 when GetSoftwareCatalogueEntry returns ErrNotFound
// (software_catalogue.go:35). The MemStore returns ErrNotFound for an ID that
// is not in the catalogue (store.go:3644).
//
// The test fails if the not-found branch is removed or changed, because the
// handler would then return a different status for a missing entry. Only the
// status code is asserted, not the message text.
func TestSoftwareCatalogueGetEntryNotFoundReturns404(t *testing.T) {
	store := NewMemStore()

	owner := makeTestAdmin("owner-catalogue-get", auth.RoleOwner, nil)
	srv := &Server{deps: Dependencies{Store: store}}

	const missingID = "00000000-0000-0000-0000-000000000000"
	req := httptest.NewRequest(http.MethodGet, "/api/v1/software-catalogue/"+missingID, nil)
	req.SetPathValue("entryID", missingID)
	req = req.WithContext(auth.WithPrincipal(req.Context(), &auth.Session{}, owner))
	rec := httptest.NewRecorder()
	srv.handleGetSoftwareCatalogueEntry(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("owner: GET software-catalogue entry not found = %d, want 404: %s", rec.Code, rec.Body.String())
	}
}
