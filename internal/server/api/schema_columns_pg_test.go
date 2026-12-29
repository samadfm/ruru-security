// SPDX-License-Identifier: AGPL-3.0-only
package api

import (
	"context"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
)

var (
	reLineComment = regexp.MustCompile(`(?m)//.*$`)
	reInsertCols  = regexp.MustCompile(`(?is)\bINSERT\s+INTO\s+([a-zA-Z_][a-zA-Z0-9_]*)\s*\(([^)]+)\)`)
	reFromTable   = regexp.MustCompile(`(?is)\bFROM\s+([a-zA-Z_][a-zA-Z0-9_]*)`)
	reIntoTable   = regexp.MustCompile(`(?is)\b(?:INSERT\s+INTO|UPDATE)\s+([a-zA-Z_][a-zA-Z0-9_]*)`)
)

// TestPgSQLColumnsExistInSchema checks every xxxCols constant and every INSERT
// column list in internal/server/api/*.go against information_schema.columns
// on the real migrated PostgreSQL database (RURU_TEST_API_DSN).
func TestPgSQLColumnsExistInSchema(t *testing.T) {
	pg := newPg(t)
	ctx := context.Background()

	schemaCols := make(map[string]map[string]bool)
	if err := pg.DB.InInstallation(ctx, false, false, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT table_name, column_name
			  FROM information_schema.columns
			 WHERE table_schema = 'public'`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var tbl, col string
			if err := rows.Scan(&tbl, &col); err != nil {
				return err
			}
			if schemaCols[tbl] == nil {
				schemaCols[tbl] = make(map[string]bool)
			}
			schemaCols[tbl][col] = true
		}
		return rows.Err()
	}); err != nil {
		t.Fatalf("query information_schema.columns: %v", err)
	}

	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}

	fset := token.NewFileSet()
	checkedConsts := 0
	checkedInserts := 0

	for _, file := range files {
		if strings.HasSuffix(file, "_test.go") {
			continue
		}
		srcBytes, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		src := reLineComment.ReplaceAllString(string(srcBytes), "")

		f, err := parser.ParseFile(fset, file, srcBytes, 0)
		if err != nil {
			t.Fatalf("parse %s: %v", file, err)
		}

		// 1. Collect all xxxCols string constants in this file.
		colsConsts := make(map[string]string)
		for _, decl := range f.Decls {
			gd, ok := decl.(*ast.GenDecl)
			if !ok || gd.Tok != token.CONST {
				continue
			}
			for _, spec := range gd.Specs {
				vs, ok := spec.(*ast.ValueSpec)
				if !ok {
					continue
				}
				for i, ident := range vs.Names {
					if !strings.HasSuffix(ident.Name, "Cols") || i >= len(vs.Values) {
						continue
					}
					if lit, ok := vs.Values[i].(*ast.BasicLit); ok && lit.Kind == token.STRING {
						val, uErr := strconv.Unquote(lit.Value)
						if uErr == nil {
							colsConsts[ident.Name] = val
						}
					}
				}
			}
		}

		// 2. For each xxxCols constant, find the table(s) it is used with in this file.
		for constName, colList := range colsConsts {
			tables := findTablesForColsConst(src, constName)
			if len(tables) == 0 {
				t.Errorf("%s: could not determine table for %s", file, constName)
				continue
			}
			cols := parseSelectColList(colList)
			for _, tbl := range tables {
				tblCols, ok := schemaCols[tbl]
				if !ok {
					t.Errorf("table %s does not exist in schema (from %s in %s)", tbl, constName, file)
					continue
				}
				checkedConsts++
				for _, col := range cols {
					if !tblCols[col] {
						t.Errorf("table %s: missing column %s (from %s in %s)", tbl, col, constName, file)
					}
				}
			}
		}

		// 3. Check every INSERT INTO <table> (<cols>) in string literals in this file.
		ast.Inspect(f, func(n ast.Node) bool {
			lit, ok := n.(*ast.BasicLit)
			if !ok || lit.Kind != token.STRING {
				return true
			}
			val, uErr := strconv.Unquote(lit.Value)
			if uErr != nil {
				return true
			}
			for _, m := range reInsertCols.FindAllStringSubmatch(val, -1) {
				tbl := strings.ToLower(strings.TrimSpace(m[1]))
				tblCols, ok := schemaCols[tbl]
				if !ok {
					t.Errorf("table %s does not exist in schema (from INSERT in %s)", tbl, file)
					continue
				}
				checkedInserts++
				for _, rawCol := range splitTopLevelComma(m[2]) {
					col := strings.ToLower(strings.TrimSpace(rawCol))
					if col == "" {
						continue
					}
					if !tblCols[col] {
						t.Errorf("table %s: missing column %s (from INSERT in %s)", tbl, col, file)
					}
				}
			}
			return true
		})
	}

	if checkedConsts == 0 || checkedInserts == 0 {
		t.Fatalf("sanity check failed: checkedConsts=%d checkedInserts=%d", checkedConsts, checkedInserts)
	}
}

// findTablesForColsConst locates table names paired with constName in src.
func findTablesForColsConst(src, constName string) []string {
	seen := make(map[string]bool)
	var out []string
	reUse := regexp.MustCompile(`\b` + regexp.QuoteMeta(constName) + `\b`)
	for _, loc := range reUse.FindAllStringIndex(src, -1) {
		end := loc[1] + 240
		if end > len(src) {
			end = len(src)
		}
		after := src[loc[1]:end]
		// Skip the const declaration itself.
		if strings.HasPrefix(strings.TrimSpace(after), "=") {
			continue
		}
		if m := reFromTable.FindStringSubmatch(after); len(m) == 2 {
			tbl := strings.ToLower(m[1])
			if !seen[tbl] {
				seen[tbl] = true
				out = append(out, tbl)
			}
			continue
		}
		// Check backwards for INSERT INTO <table> ... RETURNING + constName
		start := loc[0] - 800
		if start < 0 {
			start = 0
		}
		before := src[start:loc[0]]
		if strings.Contains(strings.ToUpper(before), "RETURNING") {
			all := reIntoTable.FindAllStringSubmatch(before, -1)
			for k := len(all) - 1; k >= 0; k-- {
				tbl := strings.ToLower(all[k][1])
				if tbl == "set" {
					continue
				}
				if !seen[tbl] {
					seen[tbl] = true
					out = append(out, tbl)
				}
				break
			}
		}
	}
	return out
}

func splitTopLevelComma(s string) []string {
	var parts []string
	depth := 0
	start := 0
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '(':
			depth++
		case ')':
			if depth > 0 {
				depth--
			}
		case ',':
			if depth == 0 {
				parts = append(parts, s[start:i])
				start = i + 1
			}
		}
	}
	parts = append(parts, s[start:])
	return parts
}

func parseSelectColList(colList string) []string {
	var cols []string
	for _, expr := range splitTopLevelComma(colList) {
		c := extractColumnName(expr)
		if c != "" {
			cols = append(cols, c)
		}
	}
	return cols
}

func extractColumnName(expr string) string {
	s := strings.TrimSpace(expr)
	if s == "" {
		return ""
	}
	// Strip trailing "AS alias" if present.
	if idx := strings.LastIndex(strings.ToUpper(s), " AS "); idx > 0 {
		s = strings.TrimSpace(s[:idx])
	}
	// Unwrap COALESCE(arg, ...) or to_char(arg, ...)
	lower := strings.ToLower(s)
	for _, fn := range []string{"coalesce(", "to_char("} {
		if strings.HasPrefix(lower, fn) && strings.HasSuffix(s, ")") {
			inner := s[len(fn) : len(s)-1]
			args := splitTopLevelComma(inner)
			if len(args) > 0 {
				s = strings.TrimSpace(args[0])
				lower = strings.ToLower(s)
			}
		}
	}
	// Strip PostgreSQL ::type casts.
	if idx := strings.Index(s, "::"); idx >= 0 {
		s = strings.TrimSpace(s[:idx])
	}
	// Strip table alias prefix like "t." or "d.".
	if dot := strings.LastIndex(s, "."); dot >= 0 {
		s = strings.TrimSpace(s[dot+1:])
	}
	s = strings.ToLower(strings.TrimSpace(s))
	// Ignore string/numeric literals or expressions that are not simple identifiers.
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if !((ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') || ch == '_') {
			return ""
		}
	}
	return s
}
