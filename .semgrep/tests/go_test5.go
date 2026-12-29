//go:build ignore

package main
import "net/http"
func handler(r *http.Request) {
  tenantID := r.URL.Query().Get("tenant_id")
  // ruleid: ruru-go-tenant-from-request
  InTenants(tenantID)
}

package main
import "net/http"
type Store struct{}
func (s *Store) InTenants(tenantID string) {}
func handler(r *http.Request) {
  s := &Store{}
  tenantID := r.FormValue("tenant_id")
  // ruleid: ruru-go-tenant-from-request
  s.InTenants(tenantID)
}

package main
import "net/http"
type Scope struct{}
func (s *Scope) TenantID(tenantID string) {}
func handler(r *http.Request) {
  s := &Scope{}
  tenantID := r.URL.Query().Get("tenant_id")
  // ruleid: ruru-go-tenant-from-request
  s.TenantID(tenantID)
}

package main
import (
  "context"
  "net/http"
)
func handler(r *http.Request) {
  tenantID := getTenantFromSession(r.Context())
  // ok: ruru-go-tenant-from-request
  InTenants(tenantID)
}
func getTenantFromSession(ctx context.Context) string {
  return "tenant-from-session"
}