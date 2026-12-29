// SPDX-License-Identifier: AGPL-3.0-only
package api

import (
	"go/ast"
	"go/token"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"golang.org/x/tools/go/packages"
)

// TestSignedCommandHandlersRequireStepUp parses all Go files in the api package
// and verifies that every handler function that can create a signed device command
// calls requireActionStepUp or VerifyActionStepUp (or uses a helper that does).
func TestSignedCommandHandlersRequireStepUp(t *testing.T) {
	t.Parallel()

	// Get the directory of this test file
	_, filename, _, _ := runtime.Caller(0)
	apiDir := filepath.Dir(filename)

	// Load the api package with syntax trees
	cfg := &packages.Config{
		Mode: packages.NeedSyntax | packages.NeedTypes | packages.NeedFiles | packages.NeedName,
		Dir:  apiDir,
		// Tests: false means we don't load test files
		Tests: false,
	}
	pkgs, err := packages.Load(cfg, ".")
	if err != nil {
		t.Fatalf("load api package: %v", err)
	}
	if len(pkgs) == 0 {
		t.Fatalf("no packages loaded")
	}
	if packages.PrintErrors(pkgs) > 0 {
		t.Fatalf("errors loading package")
	}

	pkg := pkgs[0]
	if pkg.Types == nil || len(pkg.Syntax) == 0 {
		t.Fatalf("package has no syntax trees")
	}

	fset := pkg.Fset

	// Collect all functions that create signed commands
	signedCmdCreators := findSignedCommandCreators(pkg, fset)
	t.Logf("Found %d signed command creators:", len(signedCmdCreators))
	for _, c := range signedCmdCreators {
		t.Logf("  %s (file: %s, line: %d, action: %s)", c.Name, c.File, c.Line, c.ActionType)
	}

	// Build call graph: which functions call which
	callGraph := buildCallGraph(pkg)

	// Find all handler functions (HTTP handlers)
	handlers := findHandlerFunctions(pkg)
	t.Logf("Found %d handlers:", len(handlers))
	for _, h := range handlers {
		t.Logf("  %s", h.Name.Name)
	}

	// For each handler, check if it (transitively) creates signed commands
	// and if so, verify it calls requireActionStepUp or VerifyActionStepUp
	var failures []string

	allowList := map[string]string{
		// Agent-initiated or automatic commands that don't require admin step-up
		"handleListPendingDeviceCommands": "agent-initiated command polling, no admin action",
		"OfferPendingCommands":            "agent-initiated command offer from cmd/ruru-server/server.go",
		"handleSignCommand":               "signature collection only, step-up already done at command creation",
		"handleCancelSignedCommand":       "cancellation only, step-up already done at command creation",
		// Two stage flow: these only create a PENDING command. It cannot run until an admin passkey
		// signs it in handleSignCommand and the agent verifies that signature; the server never mints one.
		"handleCreateSignedCommand":          "creates a pending command; execution needs the admin passkey signature",
		"handleCreateBitLockerEnableCommand": "creates a pending command; execution needs the admin passkey signature",
		// Internal helper functions, not HTTP handlers
		"createPolicyApplyCommandsForClient": "helper called by handlers that do step-up",
		"createPolicyApplyCommandForDevice":  "helper called by handlers that do step-up",
		// Read-only RMM background tools (process.list, service.list, eventlog.read, file.browse).
		// Per B-100/B-101 these create signed commands but do not require passkey step-up;
		// only process.kill and service.restart require step-up.
		"handleListProcesses": "read-only RMM tool, no step-up required",
		"handleListServices":  "read-only RMM tool, no step-up required",
		"handleReadEventLog":  "read-only RMM tool, no step-up required",
		"handleBrowseFiles":   "read-only RMM tool, no step-up required",
	}

	for _, handler := range handlers {
		handlerName := handler.Name.Name
		if _, ok := allowList[handlerName]; ok {
			continue
		}

		// Check if this handler (transitively) calls any signed command creator
		if reachesSignedCmdCreator(handlerName, signedCmdCreators, callGraph) {
			// Check if handler calls requireActionStepUp or VerifyActionStepUp
			if !callsStepUp(handlerName, pkg, callGraph) {
				failures = append(failures, handlerName)
			}
		}
	}

	if len(failures) > 0 {
		t.Errorf("The following handlers create signed commands without step-up:\n%s", strings.Join(failures, "\n"))
	}
}

// signedCmdCreator represents a function that creates signed commands
type signedCmdCreator struct {
	Name       string
	File       string
	Line       int
	ActionType string // e.g., "policy.apply", "software.install", or "generic"
}

// findSignedCommandCreators finds all functions that construct signedcmd.Envelope
// or call the policy apply command helpers
func findSignedCommandCreators(pkg *packages.Package, fset *token.FileSet) []signedCmdCreator {
	var creators []signedCmdCreator

	for i, file := range pkg.Syntax {
		var fileName string
		if i < len(pkg.CompiledGoFiles) {
			fileName = pkg.CompiledGoFiles[i]
		} else {
			fileName = "<unknown>"
		}

		// First, find all composite literals of type signedcmd.Envelope
		ast.Inspect(file, func(n ast.Node) bool {
			compLit, ok := n.(*ast.CompositeLit)
			if !ok {
				return true
			}

			// Check if it's a signedcmd.Envelope{...}
			sel, ok := compLit.Type.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			ident, ok := sel.X.(*ast.Ident)
			if !ok || ident.Name != "signedcmd" || sel.Sel.Name != "Envelope" {
				return true
			}

			// Find the containing function
			fn := findEnclosingFunc(file, compLit.Pos())
			if fn != nil {
				actionType := extractActionType(compLit)
				creators = append(creators, signedCmdCreator{
					Name:       fn.Name.Name,
					File:       fileName,
					Line:       fset.Position(compLit.Pos()).Line,
					ActionType: actionType,
				})
			}
			return true
		})

		// Also check for createPolicyApplyCommandsForClient / createPolicyApplyCommandForDevice calls
		ast.Inspect(file, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}

			if sel, ok := call.Fun.(*ast.SelectorExpr); ok {
				if ident, ok := sel.X.(*ast.Ident); ok && ident.Name == "s" {
					if sel.Sel.Name == "createPolicyApplyCommandsForClient" || sel.Sel.Name == "createPolicyApplyCommandForDevice" {
						fn := findEnclosingFunc(file, call.Pos())
						if fn != nil {
							creators = append(creators, signedCmdCreator{
								Name:       fn.Name.Name,
								File:       fileName,
								Line:       fset.Position(call.Pos()).Line,
								ActionType: "policy.apply",
							})
						}
					}
				}
			}

			return true
		})
	}

	return creators
}

// buildCallGraph builds a map of function -> set of functions it calls
func buildCallGraph(pkg *packages.Package) map[string]map[string]bool {
	callGraph := make(map[string]map[string]bool)

	for _, file := range pkg.Syntax {
		ast.Inspect(file, func(n ast.Node) bool {
			fn, ok := n.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				return true
			}

			callerName := fn.Name.Name
			if _, ok := callGraph[callerName]; !ok {
				callGraph[callerName] = make(map[string]bool)
			}

			ast.Inspect(fn.Body, func(n ast.Node) bool {
				call, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}

				var calleeName string
				if ident, ok := call.Fun.(*ast.Ident); ok {
					calleeName = ident.Name
				} else if sel, ok := call.Fun.(*ast.SelectorExpr); ok {
					if ident, ok := sel.X.(*ast.Ident); ok {
						calleeName = ident.Name + "." + sel.Sel.Name
					} else {
						calleeName = sel.Sel.Name
					}
				}

				if calleeName != "" {
					callGraph[callerName][calleeName] = true
				}
				return true
			})
			return true
		})
	}

	return callGraph
}

// findHandlerFunctions finds all HTTP handler functions in the package
func findHandlerFunctions(pkg *packages.Package) []*ast.FuncDecl {
	var handlers []*ast.FuncDecl

	for _, file := range pkg.Syntax {
		for _, decl := range file.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok {
				continue
			}
			// Check if it's an HTTP handler: func (s *Server) handleXxx(w http.ResponseWriter, r *http.Request)
			if fn.Recv != nil && len(fn.Recv.List) > 0 {
				if starExpr, ok := fn.Recv.List[0].Type.(*ast.StarExpr); ok {
					if ident, ok := starExpr.X.(*ast.Ident); ok && ident.Name == "Server" {
						if strings.HasPrefix(fn.Name.Name, "handle") {
							handlers = append(handlers, fn)
						}
					}
				}
			}
		}
	}

	return handlers
}

// findEnclosingFunc finds the function declaration that encloses the given position
func findEnclosingFunc(file *ast.File, pos token.Pos) *ast.FuncDecl {
	var result *ast.FuncDecl
	ast.Inspect(file, func(n ast.Node) bool {
		fn, ok := n.(*ast.FuncDecl)
		if !ok || fn.Body == nil {
			return true
		}
		if fn.Pos() <= pos && pos <= fn.End() {
			result = fn
			return false // stop searching
		}
		return true
	})
	return result
}

// extractActionType extracts the Action field value from a signedcmd.Envelope composite literal
func extractActionType(compLit *ast.CompositeLit) string {
	for _, elt := range compLit.Elts {
		if kv, ok := elt.(*ast.KeyValueExpr); ok {
			if key, ok := kv.Key.(*ast.Ident); ok && key.Name == "Action" {
				if val, ok := kv.Value.(*ast.SelectorExpr); ok {
					if ident, ok := val.X.(*ast.Ident); ok && ident.Name == "signedcmd" {
						return val.Sel.Name
					}
				}
				if val, ok := kv.Value.(*ast.BasicLit); ok && val.Kind == token.STRING {
					return strings.Trim(val.Value, `"`)
				}
			}
		}
	}
	return "unknown"
}

// reachesSignedCmdCreator checks if a function transitively calls any signed command creator
func reachesSignedCmdCreator(funcName string, creators []signedCmdCreator, callGraph map[string]map[string]bool) bool {
	creatorNames := make(map[string]bool)
	for _, c := range creators {
		creatorNames[c.Name] = true
	}

	visited := make(map[string]bool)
	queue := []string{funcName}

	for len(queue) > 0 {
		current := queue[0]
		queue = queue[1:]

		if visited[current] {
			continue
		}
		visited[current] = true

		if creatorNames[current] {
			return true
		}

		for callee := range callGraph[current] {
			// Strip receiver prefix if present (e.g., "s.createPolicyApplyCommandsForClient" -> "createPolicyApplyCommandsForClient")
			calleeBase := callee
			if idx := strings.LastIndex(callee, "."); idx >= 0 {
				calleeBase = callee[idx+1:]
			}
			if creatorNames[calleeBase] || creatorNames[callee] {
				return true
			}
			queue = append(queue, callee)
		}
	}

	return false
}

// callsStepUp checks if a function (transitively) calls requireActionStepUp or VerifyActionStepUp
func callsStepUp(funcName string, pkg *packages.Package, callGraph map[string]map[string]bool) bool {
	// First check directly in the function
	for _, file := range pkg.Syntax {
		for _, decl := range file.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Name.Name != funcName {
				continue
			}
			if fn.Body != nil {
				if directlyCallsStepUp(fn.Body) {
					return true
				}
			}
		}
	}

	// Check transitive calls through call graph
	visited := make(map[string]bool)
	queue := []string{funcName}

	for len(queue) > 0 {
		current := queue[0]
		queue = queue[1:]

		if visited[current] {
			continue
		}
		visited[current] = true

		// Check if current directly calls step-up
		for _, file := range pkg.Syntax {
			for _, decl := range file.Decls {
				fn, ok := decl.(*ast.FuncDecl)
				if !ok || fn.Name.Name != current {
					continue
				}
				if fn.Body != nil && directlyCallsStepUp(fn.Body) {
					return true
				}
			}
		}

		for callee := range callGraph[current] {
			calleeBase := callee
			if idx := strings.LastIndex(callee, "."); idx >= 0 {
				calleeBase = callee[idx+1:]
			}
			queue = append(queue, callee)
			queue = append(queue, calleeBase)
		}
	}

	return false
}

// directlyCallsStepUp checks if an AST node contains a call to requireActionStepUp or VerifyActionStepUp
func directlyCallsStepUp(node ast.Node) bool {
	found := false
	ast.Inspect(node, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}

		// Check for s.requireActionStepUp, s.VerifyActionStepUp, or
		// s.requireHomeCustomerActionStepUp (Home customer portal device actions).
		if sel, ok := call.Fun.(*ast.SelectorExpr); ok {
			if ident, ok := sel.X.(*ast.Ident); ok && ident.Name == "s" {
				if sel.Sel.Name == "requireActionStepUp" || sel.Sel.Name == "VerifyActionStepUp" || sel.Sel.Name == "requireHomeCustomerActionStepUp" {
					found = true
					return false
				}
			}

			// Check for s.deps.Auth.VerifyActionStepUp or s.deps.Auth.VerifyActionStepUpTarget
			// This is a selector chain: s.deps.Auth.VerifyActionStepUp
			if selX, ok := sel.X.(*ast.SelectorExpr); ok {
				if selY, ok := selX.X.(*ast.SelectorExpr); ok {
					if ident, ok := selY.X.(*ast.Ident); ok && ident.Name == "s" {
						if selY.Sel.Name == "deps" && selX.Sel.Name == "Auth" {
							if sel.Sel.Name == "VerifyActionStepUp" || sel.Sel.Name == "VerifyActionStepUpTarget" || sel.Sel.Name == "VerifyHomeCustomerActionStepUp" {
								found = true
								return false
							}
						}
					}
				}
			}
		}

		return true
	})
	return found
}
