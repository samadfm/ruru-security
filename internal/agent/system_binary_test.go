// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// TestNoBareExecCommand scans the agent source tree for exec.Command or exec.CommandContext
// calls with a bare program name (string literal without path separators) and fails if any are found.
// Allowed exceptions: test files, and calls where the program is a variable (not a string literal).
func TestNoBareExecCommand(t *testing.T) {
	// Find repo root by looking for go.mod
	repoRoot, err := findRepoRoot()
	if err != nil {
		t.Fatalf("find repo root: %v", err)
	}

	// Directories to scan (agent code only), relative to repo root
	scanDirs := []string{
		filepath.Join(repoRoot, "cmd", "ruru-agent"),
		filepath.Join(repoRoot, "internal", "agent"),
		filepath.Join(repoRoot, "internal", "guard"),
		filepath.Join(repoRoot, "internal", "shield"),
		filepath.Join(repoRoot, "internal", "shadow"),
	}

	// Regex to match exec.Command or exec.CommandContext with a string literal as first arg
	// that doesn't contain a path separator (bare name)
	bareCommandRe := regexp.MustCompile(`exec\.Command(Context)?\s*\(\s*context\.[A-Za-z]+\s*,\s*"[^"/\\]+"\s*,`)

	var violations []string

	for _, dir := range scanDirs {
		err := filepath.WalkDir(dir, func(path string, d os.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() {
				return nil
			}
			if !strings.HasSuffix(path, ".go") {
				return nil
			}
			// Skip test files
			if strings.HasSuffix(path, "_test.go") {
				return nil
			}

			content, err := os.ReadFile(path)
			if err != nil {
				return err
			}

			// Parse the file to find exec.Command calls
			fset := token.NewFileSet()
			f, err := parser.ParseFile(fset, path, content, parser.ParseComments)
			if err != nil {
				// If we can't parse, fall back to regex
				lines := strings.Split(string(content), "\n")
				for i, line := range lines {
					if bareCommandRe.MatchString(line) {
						// Check if it's a false positive (variable, not string literal)
						if !isLikelyFalsePositive(line) {
							violations = append(violations, fmtViolation(path, i+1, line))
						}
					}
				}
				return nil
			}

			// Walk the AST to find exec.Command calls
			ast.Inspect(f, func(n ast.Node) bool {
				call, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				// Check if it's exec.Command or exec.CommandContext
				sel, ok := call.Fun.(*ast.SelectorExpr)
				if !ok {
					return true
				}
				if sel.Sel.Name != "Command" && sel.Sel.Name != "CommandContext" {
					return true
				}
				// Check if the receiver is "exec"
				ident, ok := sel.X.(*ast.Ident)
				if !ok || ident.Name != "exec" {
					return true
				}

				// First argument after context (if CommandContext) is the program
				startArg := 0
				if sel.Sel.Name == "CommandContext" {
					startArg = 1 // skip context
				}
				if len(call.Args) <= startArg {
					return true
				}
				firstArg := call.Args[startArg]
				// Check if it's a string literal
				lit, ok := firstArg.(*ast.BasicLit)
				if !ok || lit.Kind != token.STRING {
					return true // Variable or other expression, OK
				}
				// Extract the string value (without quotes)
				progName := strings.Trim(lit.Value, `"`)
				// Check if it's a bare name (no path separator)
				if !strings.Contains(progName, "/") && !strings.Contains(progName, "\\") {
					// Get position
					pos := fset.Position(lit.Pos())
					violations = append(violations, fmtViolation(path, pos.Line, progName))
				}
				return true
			})

			return nil
		})
		if err != nil {
			t.Fatalf("WalkDir %s: %v", dir, err)
		}
	}

	if len(violations) > 0 {
		t.Fatalf("Found %d bare exec.Command calls (program name without absolute path):\n%s",
			len(violations), strings.Join(violations, "\n"))
	}
}

func isLikelyFalsePositive(line string) bool {
	// Lines that use variables or systemBinary helpers
	trimmed := strings.TrimSpace(line)
	if strings.Contains(trimmed, "systemBinary") ||
		strings.Contains(trimmed, "wingetPath") ||
		strings.Contains(trimmed, "SystemBinaryForTest") ||
		strings.Contains(trimmed, "WingetPathForTest") ||
		strings.Contains(trimmed, "ResolveSystemBinary") ||
		strings.Contains(trimmed, "ResolveWingetPath") ||
		strings.Contains(trimmed, "systemctlPath") {
		return true
	}
	// If the first arg is clearly a variable (not a string literal)
	if strings.Contains(trimmed, `exec.Command(`) || strings.Contains(trimmed, `exec.CommandContext(`) {
		// Check if first arg after ( or context is a quoted string
		re := regexp.MustCompile(`exec\.Command(Context)?\s*\([^"]*"([^"/\\]+)"`)
		matches := re.FindStringSubmatch(trimmed)
		if len(matches) >= 3 {
			// It's a bare string literal
			return false
		}
	}
	return true
}

func fmtViolation(path string, line int, detail string) string {
	return fmt.Sprintf("%s:%d: bare program name %q", path, line, detail)
}

func findRepoRoot() (string, error) {
	dir, err := os.Getwd()
	if err != nil {
		return "", err
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir, nil
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			break
		}
		dir = parent
	}
	return "", errors.New("go.mod not found")
}
