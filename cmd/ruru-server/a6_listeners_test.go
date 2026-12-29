// SPDX-License-Identifier: AGPL-3.0-only
package main

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ruru-security/ruru/internal/approval"
	serverapi "github.com/ruru-security/ruru/internal/server/api"
	"github.com/ruru-security/ruru/internal/server/auth"
	serversync "github.com/ruru-security/ruru/internal/server/sync"
)

func newRawPathReq(method, rawTarget string) *http.Request {
	req := httptest.NewRequest(method, "/", nil)
	req.URL = &url.URL{
		Path:    rawTarget,
		RawPath: rawTarget,
	}
	req.RequestURI = rawTarget
	return req
}

// TestA6PathMiddlewareWrapsOutsideServeMuxOnAllListeners verifies A6:
// RejectUnsafePathMiddleware executes OUTSIDE http.ServeMux on the agent
// listener, console listener, and REST API handler so Go's ServeMux never
// auto-redirects // or .. (301/307) and %25 / %00 are always rejected with 400.
func TestA6PathMiddlewareWrapsOutsideServeMuxOnAllListeners(t *testing.T) {
	t.Parallel()

	rp := approval.RelyingParty{ID: "localhost", Origin: "https://localhost:9443"}
	authSvc, err := auth.NewService(auth.Config{RP: rp, Store: auth.NewMemStore()})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	apiSrv, err := serverapi.NewServer(serverapi.Dependencies{
		CanonicalOrigin: rp.Origin,
		AllowedOrigins:  []string{rp.Origin},
		Store:           serverapi.NewMemStore(),
		Auth:            authSvc,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	rt := &Runtime{
		apiServer:  apiSrv,
		heartbeats: serversync.NewHeartbeatStore(nil, serversync.HeartbeatConfig{}),
		limiter:    serversync.NewStreamLimiter(serversync.AgentLimitsConfig{}),
	}

	listeners := []struct {
		name    string
		handler http.Handler
		paths   []string
	}{
		{
			name:    "consoleHandler (port 9443)",
			handler: withSecurityHeaders(rt.consoleHandler()),
			paths: []string{
				"//api/v1/clients",
				"/api/v1//setup/complete",
				"/api/v1/auth/../clients",
				"/api/v1/clients%252f",
				"/api/v1/clients%00",
				"/healthz;foo=1",
			},
		},
		{
			name:    "agentHandler (port 8443)",
			handler: rt.agentHandler(),
			paths: []string{
				"//agent/v1/heartbeat",
				"/agent/v1//download/windows/amd64",
				"/agent/v1/download/../heartbeat",
				"/agent/v1/download/windows%252Famd64",
				"/healthz%00",
				"/agent/v1/report;x=1",
			},
		},
		{
			name:    "api.Server.Handler (REST API v1)",
			handler: apiSrv.Handler(),
			paths: []string{
				"//api/v1/setup/complete",
				"/api/v1/auth/../setup/complete",
				"/api/v1/setup%252Fcomplete",
				"/api/v1/setup/complete%00",
				"/api/v1/clients;a=1",
			},
		},
	}

	for _, l := range listeners {
		for _, p := range l.paths {
			rec := httptest.NewRecorder()
			l.handler.ServeHTTP(rec, newRawPathReq(http.MethodGet, p))
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("%s path %q: got HTTP %d, want 400 (middleware must wrap OUTSIDE ServeMux so no 301/307 or bypass occurs)",
					l.name, p, rec.Code)
			}
		}
	}
}

// TestA6NoHandlerCallsURLPathUnescape enforces A6 via Go AST inspection:
// no non-test file in internal/server or cmd/ruru-server may call url.PathUnescape.
func TestA6NoHandlerCallsURLPathUnescape(t *testing.T) {
	roots := []string{
		filepath.Join("..", "..", "internal", "server"),
		filepath.Join("..", "..", "cmd", "ruru-server"),
	}
	fset := token.NewFileSet()
	scanned := 0

	for _, root := range roots {
		err := filepath.WalkDir(root, func(path string, d fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			if d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return nil
			}
			scanned++
			file, err := parser.ParseFile(fset, path, nil, 0)
			if err != nil {
				return err
			}
			ast.Inspect(file, func(n ast.Node) bool {
				sel, ok := n.(*ast.SelectorExpr)
				if !ok {
					return true
				}
				if sel.Sel != nil && sel.Sel.Name == "PathUnescape" {
					t.Errorf("A6 VIOLATION: %s calls PathUnescape (forbidden in server handlers)", path)
				}
				return true
			})
			return nil
		})
		if err != nil {
			t.Fatalf("WalkDir(%s): %v", root, err)
		}
	}
	if scanned < 20 {
		t.Fatalf("expected to scan >= 20 server Go files, scanned %d", scanned)
	}
}
