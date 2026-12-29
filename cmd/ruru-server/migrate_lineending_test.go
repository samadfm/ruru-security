// SPDX-License-Identifier: AGPL-3.0-only
package main

import (
	"crypto/sha256"
	"encoding/hex"
	"testing"
)

func digestOf(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func TestMigrationChecksumAcceptsOnlyLineEndingDifferences(t *testing.T) {
	lf := "CREATE TABLE a (id int);\nINSERT INTO a VALUES (1);\n"
	crlf := "CREATE TABLE a (id int);\r\nINSERT INTO a VALUES (1);\r\n"
	file := MigrationFile{Name: "0001_a.sql", SQL: lf, SHA256: digestOf(lf), LineEndingSHA256: otherLineEndingDigest([]byte(lf))}

	// Recorded from a CRLF checkout, current build is LF: still the same migration.
	if _, err := verifyAppliedState(map[string]appliedRecord{"0001_a.sql": {SHA256: digestOf(crlf)}}, []MigrationFile{file}); err != nil {
		t.Fatalf("CRLF recorded against LF build was refused: %v", err)
	}
	// Recorded from LF and current build is CRLF.
	crlfFile := MigrationFile{Name: "0001_a.sql", SQL: crlf, SHA256: digestOf(crlf), LineEndingSHA256: otherLineEndingDigest([]byte(crlf))}
	if _, err := verifyAppliedState(map[string]appliedRecord{"0001_a.sql": {SHA256: digestOf(lf)}}, []MigrationFile{crlfFile}); err != nil {
		t.Fatalf("LF recorded against CRLF build was refused: %v", err)
	}
	// A real change to the text is still refused, whatever the line endings.
	changed := "CREATE TABLE a (id int);\nINSERT INTO a VALUES (2);\n"
	for _, rec := range []string{digestOf(changed), digestOf("CREATE TABLE a (id int);\r\nINSERT INTO a VALUES (2);\r\n")} {
		if _, err := verifyAppliedState(map[string]appliedRecord{"0001_a.sql": {SHA256: rec}}, []MigrationFile{file}); err == nil {
			t.Fatal("a changed migration was accepted")
		}
	}
}

func TestMigrationLegacyChecksumIsPinnedToOneFile(t *testing.T) {
	legacy := legacyMigrationChecksums["0048_feature_flags.sql"]
	text := "SELECT 1;\n"
	ok := MigrationFile{Name: "0048_feature_flags.sql", SQL: text, SHA256: digestOf(text)}
	if _, err := verifyAppliedState(map[string]appliedRecord{"0048_feature_flags.sql": {SHA256: legacy}}, []MigrationFile{ok}); err != nil {
		t.Fatalf("legacy digest of 0048 was refused: %v", err)
	}
	other := MigrationFile{Name: "0049_other.sql", SQL: text, SHA256: digestOf(text)}
	if _, err := verifyAppliedState(map[string]appliedRecord{"0049_other.sql": {SHA256: legacy}}, []MigrationFile{other}); err == nil {
		t.Fatal("legacy digest was accepted for a different file")
	}
}
