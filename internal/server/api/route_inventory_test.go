// SPDX-License-Identifier: AGPL-3.0-only
package api

import (
	"go/ast"
	"go/parser"
	"go/token"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
)

// RouteInfo describes a single mounted API route extracted from source.
type RouteInfo struct {
	Method      string
	Path        string
	Middlewares []string
	File        string
	Line        int
}

// TestRouteInventory parses router.go and exposure.go to verify middleware
// requirements on every registered route.
func TestRouteInventory(t *testing.T) {
	_, filename, _, _ := runtime.Caller(0)
	apiDir := filepath.Dir(filename)
	routerPath := filepath.Join(apiDir, "router.go")
	exposurePath := filepath.Join(apiDir, "exposure.go")

	routes := parseRoutes(t, routerPath)
	exposureRoutes := parseRoutes(t, exposurePath)
	routes = append(routes, exposureRoutes...)

	if len(routes) < 100 {
		t.Fatalf("expected at least 100 routes, found %d", len(routes))
	}

	// Allow list of public routes (no session) with written reason.
	// These are the only routes allowed to not have withSession.
	publicAllowList := map[string]struct {
		Reason string
	}{
		"GET /api/v1/setup/status":                   {Reason: "Public endpoint to check if initial setup is complete; no tenant data exposed"},
		"GET /api/v1/ca/console.crt":                 {Reason: "Serves the Console CA public certificate for trust verification; no auth required"},
		"POST /api/v1/setup/register/begin":          {Reason: "Bootstrap step for initial Owner registration; guarded by SetupGate bootstrap code"},
		"POST /api/v1/setup/complete":                {Reason: "Completes initial Owner registration; guarded by SetupGate bootstrap code"},
		"GET /c/{shortName}":                         {Reason: "Client portal sign-in page; public by design for Client SSO"},
		"GET /c/{shortName}/oidc/callback":           {Reason: "OIDC callback for Client portal SSO; must accept cross-site redirect from IdP"},
		"GET /h/{shortName}":                         {Reason: "Home customer portal sign-in page; public by design"},
		"POST /api/v1/home/signup/begin":             {Reason: "Home customer sign-up initiation; rate limited, email verified"},
		"POST /api/v1/home/signup/verify":            {Reason: "Home customer email verification; no session yet"},
		"POST /api/v1/auth/login/begin":              {Reason: "Starts passkey login; no session exists yet"},
		"POST /api/v1/auth/login/complete":           {Reason: "Completes passkey login; establishes session"},
		"POST /api/v1/auth/login/password-totp":      {Reason: "Password+TOTP login; establishes session"},
		"GET /api/v1/auth/oidc/callback":             {Reason: "OIDC callback for admin SSO; must accept cross-site redirect from IdP (B-016)"},
		"GET /api/v1/auth/oidc/start":                {Reason: "Initiates OIDC login; no session yet"},
		"POST /api/v1/auth/oidc/start":               {Reason: "Initiates OIDC login (POST variant); no session yet"},
		"POST /api/v1/auth/recovery/begin":           {Reason: "Owner recovery initiation; no session yet"},
		"POST /api/v1/auth/recovery/complete":        {Reason: "Owner recovery completion; no session yet"},
		"POST /api/v1/auth/invites/begin":            {Reason: "Starts invite acceptance; no session yet"},
		"POST /api/v1/auth/invites/accept":           {Reason: "Completes invite acceptance; establishes session"},
		"POST /api/v1/auth/password-reset/request":   {Reason: "Password reset request; no session yet"},
		"POST /api/v1/auth/password-reset/complete":  {Reason: "Password reset completion; no session yet"},
		"POST /api/v1/home/auth/login/begin":         {Reason: "Home customer passkey login start; no session yet"},
		"POST /api/v1/home/auth/login/complete":      {Reason: "Home customer passkey login complete; establishes session"},
		"POST /api/v1/home/auth/login/password-totp": {Reason: "Home customer password+TOTP login; establishes session"},
		"POST /api/v1/home/signup/passkey/begin":     {Reason: "Home sign-up passkey registration start; no session yet"},
		"POST /api/v1/home/signup/totp/begin":        {Reason: "Home sign-up TOTP setup start; no session yet"},
		"POST /api/v1/home/signup/password":          {Reason: "Home sign-up with password; creates pending tenant"},
		"POST /api/v1/account-deletion/confirm":      {Reason: "Email confirmation for account deletion; token-based, no session"},
	}

	var failures []string
	clientScopedPrefix := "/api/v1/clients/{clientID}/"

	for _, r := range routes {
		key := r.Method + " " + r.Path

		// Check if route is in public allow list - if so, skip all other checks
		if _, ok := publicAllowList[key]; ok {
			continue
		}

		// Check 1: every route under /api/v1/clients/{clientID}/ must have withClient or withMSP
		if strings.HasPrefix(r.Path, clientScopedPrefix) {
			hasClientScope := false
			for _, mw := range r.Middlewares {
				if strings.Contains(mw, "withClient") || strings.Contains(mw, "RequireClientScope") || strings.Contains(mw, "withMSP") || strings.Contains(mw, "RequireMSPScope") {
					hasClientScope = true
					break
				}
			}
			if !hasClientScope {
				failures = append(failures, formatFail(r, "client-scoped route missing withClient/RequireClientScope or withMSP/RequireMSPScope middleware"))
				continue
			}
		}

		// Check 2: every non-GET route requires withSession
		if r.Method != http.MethodGet && r.Method != http.MethodHead && r.Method != http.MethodOptions {
			hasWithSession := false
			for _, mw := range r.Middlewares {
				if strings.Contains(mw, "withSession") || strings.Contains(mw, "RequireSession") || strings.Contains(mw, "RequireHomeCustomerSession") || strings.Contains(mw, "withHomeSession") {
					hasWithSession = true
					break
				}
			}
			if !hasWithSession {
				failures = append(failures, formatFail(r, "mutating route missing withSession/RequireSession middleware"))
				continue
			}
		}

		// Check 3: public routes (no session) must be in allow list
		hasAuth := false
		for _, mw := range r.Middlewares {
			if strings.Contains(mw, "withSession") || strings.Contains(mw, "RequireSession") || strings.Contains(mw, "RequireHomeCustomerSession") || strings.Contains(mw, "withHomeSession") {
				hasAuth = true
				break
			}
		}
		if !hasAuth {
			failures = append(failures, formatFail(r, "public route not in allow list; add entry with written reason"))
		}
	}

	if len(failures) > 0 {
		// Write failures to docs/reviews/T131-notes.md
		notesPath := `C:\RURU-helper\docs\reviews\T131-notes.md`
		var sb strings.Builder
		sb.WriteString("# Route Inventory Test Failures (T-131)\n\n")
		sb.WriteString("Total routes scanned: " + strconv.Itoa(len(routes)) + "\n\n")
		for _, f := range failures {
			sb.WriteString("- " + f + "\n")
		}
		_ = os.WriteFile(notesPath, []byte(sb.String()), 0644)
		t.Fatalf("route inventory check failed: %d violations (see %s)", len(failures), notesPath)
	}
}

func parseRoutes(t *testing.T, filePath string) []RouteInfo {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, filePath, nil, parser.ParseComments)
	if err != nil {
		t.Fatalf("parse %s: %v", filePath, err)
	}
	return extractRoutes(fset, f, filePath)
}

func extractRoutes(fset *token.FileSet, f *ast.File, filePath string) []RouteInfo {
	var routes []RouteInfo
	ast.Inspect(f, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		sel, ok := call.Fun.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		recv, ok := sel.X.(*ast.Ident)
		if !ok || recv.Name != "s" {
			return true
		}
		methodName := sel.Sel.Name
		if methodName != "registerPreAuth" && methodName != "registerAuthed" && methodName != "registerPreview" && methodName != "registerVaultRoute" {
			return true
		}
		if len(call.Args) < 3 {
			return true
		}
		method := extractHTTPMethod(call.Args[0])
		path := extractStringLit(call.Args[1])
		if method == "" || path == "" {
			return true
		}
		// Middleware args start at index 2 (after method and path)
		middlewares := extractMiddlewares(call.Args[2:])
		pos := fset.Position(call.Pos())
		routes = append(routes, RouteInfo{
			Method:      method,
			Path:        path,
			Middlewares: middlewares,
			File:        filepath.Base(filePath),
			Line:        pos.Line,
		})
		return true
	})
	return routes
}

func extractHTTPMethod(expr ast.Expr) string {
	// Handle http.MethodGet, http.MethodPost, etc.
	if sel, ok := expr.(*ast.SelectorExpr); ok {
		if ident, ok := sel.X.(*ast.Ident); ok && ident.Name == "http" {
			return strings.ToUpper(strings.TrimPrefix(sel.Sel.Name, "Method"))
		}
	}
	// Handle string literal (less common)
	if lit, ok := expr.(*ast.BasicLit); ok && lit.Kind == token.STRING {
		s, _ := strconv.Unquote(lit.Value)
		return strings.ToUpper(s)
	}
	return ""
}

func extractStringLit(expr ast.Expr) string {
	if lit, ok := expr.(*ast.BasicLit); ok && lit.Kind == token.STRING {
		s, _ := strconv.Unquote(lit.Value)
		return s
	}
	return ""
}

func extractMiddlewares(args []ast.Expr) []string {
	var mws []string
	for _, arg := range args {
		mws = append(mws, middlewareToString(arg)...)
	}
	return mws
}

func middlewareToString(expr ast.Expr) []string {
	switch e := expr.(type) {
	case *ast.Ident:
		return []string{e.Name}
	case *ast.CallExpr:
		if sel, ok := e.Fun.(*ast.SelectorExpr); ok {
			if ident, ok := sel.X.(*ast.Ident); ok {
				return []string{ident.Name + "." + sel.Sel.Name}
			}
			return []string{sel.Sel.Name}
		}
		if ident, ok := e.Fun.(*ast.Ident); ok {
			return []string{ident.Name}
		}
		// Recurse into call arguments
		var result []string
		for _, arg := range e.Args {
			result = append(result, middlewareToString(arg)...)
		}
		return result
	case *ast.FuncLit:
		return []string{"<func>"}
	case *ast.UnaryExpr:
		return middlewareToString(e.X)
	case *ast.BinaryExpr:
		return append(middlewareToString(e.X), middlewareToString(e.Y)...)
	case *ast.ParenExpr:
		return middlewareToString(e.X)
	default:
		return []string{"<unknown>"}
	}
}

func formatFail(r RouteInfo, msg string) string {
	return r.Method + " " + r.Path + " (" + r.File + ":" + strconv.Itoa(r.Line) + "): " + msg
}
