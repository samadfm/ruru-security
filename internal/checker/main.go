// SPDX-License-Identifier: AGPL-3.0-only
package main

import (
	"go/ast"
	"go/token"
	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/analysis/singlechecker"
)

func main() {
	singlechecker.Main(Analyzer)
}

// Analyzer is the go/analysis checker that bans dangerous patterns.
var Analyzer = &analysis.Analyzer{
	Name: "rurulint",
	Doc:  "Ruru security lint: bans exec.Command with shell, math/rand in security code, http.DefaultClient/http.Get outside SSRF dialer, uncapped io.ReadAll",
	Run:  run,
}

func run(pass *analysis.Pass) (interface{}, error) {
	for _, f := range pass.Files {
		// Skip test files for some checks
		isTest := isTestFile(pass, f)

		ast.Inspect(f, func(n ast.Node) bool {
			switch x := n.(type) {
			case *ast.CallExpr:
				checkCallExpr(pass, f, x, isTest)
			case *ast.SelectorExpr:
				checkSelectorExpr(pass, f, x, isTest)
			}
			return true
		})
	}
	return nil, nil
}

func isTestFile(pass *analysis.Pass, f *ast.File) bool {
	for _, cg := range f.Comments {
		for _, c := range cg.List {
			if c.Text == "//go:build test" || c.Text == "// +build test" {
				return true
			}
		}
	}
	return false
}

func checkCallExpr(pass *analysis.Pass, f *ast.File, call *ast.CallExpr, isTest bool) {
	// Check for exec.Command with "sh" "-c" or "cmd" "/c"
	if isExecCommandShell(pass, call) {
		pass.Reportf(call.Pos(), "exec.Command with shell (sh -c / cmd /c) is forbidden; use direct exec.Command with args")
	}

	// Check for io.ReadAll on request body without MaxBytesReader
	if isUncappedReadAll(pass, call) {
		pass.Reportf(call.Pos(), "io.ReadAll on request body without http.MaxBytesReader is forbidden")
	}

	// Check for http.Get / http.DefaultClient outside SSRF safe dialer package
	if isUnsafeHTTPGet(pass, call) {
		pass.Reportf(call.Pos(), "http.Get or http.DefaultClient is forbidden; use internal/ssrfdialer package")
	}

	// Check for math/rand in security-sensitive packages
	if isMathRandInSecurityCode(pass, f, call) {
		pass.Reportf(call.Pos(), "math/rand is forbidden in security code; use crypto/rand")
	}
}

func checkSelectorExpr(pass *analysis.Pass, f *ast.File, sel *ast.SelectorExpr, isTest bool) {
	// Check for http.DefaultClient usage
	if isHTTPDefaultClient(sel) {
		pass.Reportf(sel.Pos(), "http.DefaultClient is forbidden; use internal/ssrfdialer package")
	}
}

func isExecCommandShell(pass *analysis.Pass, call *ast.CallExpr) bool {
	// Check if it's exec.Command
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok {
		return false
	}
	if sel.Sel.Name != "Command" {
		return false
	}
	// Check if receiver is "exec"
	ident, ok := sel.X.(*ast.Ident)
	if !ok || ident.Name != "exec" {
		return false
	}

	// Check arguments for "sh" "-c" or "cmd" "/c"
	if len(call.Args) >= 2 {
		if isStringLiteral(call.Args[0], "sh") && len(call.Args) >= 3 && isStringLiteral(call.Args[1], "-c") {
			return true
		}
		if isStringLiteral(call.Args[0], "cmd") && len(call.Args) >= 3 && (isStringLiteral(call.Args[1], "/c") || isStringLiteral(call.Args[1], "/C")) {
			return true
		}
	}
	return false
}

func isStringLiteral(expr ast.Expr, value string) bool {
	lit, ok := expr.(*ast.BasicLit)
	return ok && lit.Kind == token.STRING && lit.Value == "\""+value+"\""
}

func isUncappedReadAll(pass *analysis.Pass, call *ast.CallExpr) bool {
	// Check for io.ReadAll(r.Body) or io.ReadAll(req.Body) on request body in handlers
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok || sel.Sel.Name != "ReadAll" {
		return false
	}

	// Check if it's io.ReadAll
	ident, ok := sel.X.(*ast.Ident)
	if !ok || ident.Name != "io" {
		return false
	}

	if len(call.Args) != 1 {
		return false
	}

	// Check if argument is a selector expression with .Body
	arg := call.Args[0]
	selArg, ok := arg.(*ast.SelectorExpr)
	if !ok {
		return false
	}

	if selArg.Sel.Name != "Body" {
		return false
	}

	// Check if the receiver is a request variable (r, req, request) not a response (resp, response)
	receiver, ok := selArg.X.(*ast.Ident)
	if !ok {
		return false
	}
	recvName := receiver.Name
	// Allow response bodies (resp, response, res) - only flag request bodies
	if recvName == "resp" || recvName == "response" || recvName == "res" {
		return false
	}
	// Only flag common request variable names
	if recvName != "r" && recvName != "req" && recvName != "request" {
		return false
	}

	// Check if we're in a handler function (has http.ResponseWriter and *http.Request params)
	// This is a heuristic - we check if the parent function looks like an HTTP handler
	// For now, be conservative and flag request bodies in handlers
	return true
}

func isUnsafeHTTPGet(pass *analysis.Pass, call *ast.CallExpr) bool {
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok {
		return false
	}

	// Check for http.Get
	if sel.Sel.Name == "Get" {
		if ident, ok := sel.X.(*ast.Ident); ok && ident.Name == "http" {
			return !inSSRFDialerPackage(pass)
		}
	}

	// Check for http.DefaultClient.Get or http.DefaultClient.Do
	if sel.Sel.Name == "Get" || sel.Sel.Name == "Do" {
		if xsel, ok := sel.X.(*ast.SelectorExpr); ok {
			if xsel.Sel.Name == "DefaultClient" {
				if ident, ok := xsel.X.(*ast.Ident); ok && ident.Name == "http" {
					return !inSSRFDialerPackage(pass)
				}
			}
		}
	}

	return false
}

func isHTTPDefaultClient(sel *ast.SelectorExpr) bool {
	if sel.Sel.Name != "DefaultClient" {
		return false
	}
	ident, ok := sel.X.(*ast.Ident)
	return ok && ident.Name == "http"
}

func isMathRandInSecurityCode(pass *analysis.Pass, f *ast.File, call *ast.CallExpr) bool {
	// Check if it's math/rand usage (not crypto/rand)
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok {
		return false
	}

	// Check for math/rand functions: Intn, Int63n, Float64, Float32, Perm, Shuffle, Seed, Uint32, Uint64, NormFloat64, ExpFloat64
	// crypto/rand only has Read and Prime, so we allow those.
	mathRandFuncs := map[string]bool{
		"Intn":        true,
		"Int63n":      true,
		"Float64":     true,
		"Float32":     true,
		"Perm":        true,
		"Shuffle":     true,
		"Seed":        true,
		"Uint32":      true,
		"Uint64":      true,
		"NormFloat64": true,
		"ExpFloat64":  true,
		"Int":         true,
		"Int63":       true,
		"Int31":       true,
		"Int31n":      true,
	}

	if !mathRandFuncs[sel.Sel.Name] {
		return false
	}

	if ident, ok := sel.X.(*ast.Ident); ok && ident.Name == "rand" {
		// Check if we're in a security-sensitive package
		pkgPath := pass.Pkg.Path()
		securityPackages := []string{
			"github.com/ruru-security/ruru/internal/signedcmd",
			"github.com/ruru-security/ruru/internal/guard",
			"github.com/ruru-security/ruru/internal/agent",
			"github.com/ruru-security/ruru/internal/server/auth",
			"github.com/ruru-security/ruru/internal/server/api",
			"github.com/ruru-security/ruru/internal/approval",
			"github.com/ruru-security/ruru/internal/release",
			"github.com/ruru-security/ruru/internal/updater",
			"github.com/ruru-security/ruru/internal/sign",
		}
		for _, sp := range securityPackages {
			if pkgPath == sp || (len(pkgPath) > len(sp) && pkgPath[:len(sp)] == sp) {
				return true
			}
		}
	}
	return false
}

func inSSRFDialerPackage(pass *analysis.Pass) bool {
	pkgPath := pass.Pkg.Path()
	return pkgPath == "github.com/ruru-security/ruru/internal/ssrfdialer" ||
		(len(pkgPath) > len("github.com/ruru-security/ruru/internal/ssrfdialer") &&
			pkgPath[:len("github.com/ruru-security/ruru/internal/ssrfdialer")] == "github.com/ruru-security/ruru/internal/ssrfdialer")
}
