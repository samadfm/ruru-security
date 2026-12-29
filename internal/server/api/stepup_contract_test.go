// SPDX-License-Identifier: AGPL-3.0-only
package api

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"testing"
)

func TestEveryActionStepUpHasConsoleCaller(t *testing.T) {
	const consoleDir = "../../.."

	identifierCall := regexp.MustCompile(`requireActionStepUp\([^)]*?\b(StepUpAction\w+)\s*,`)
	constantDefinition := regexp.MustCompile(`\b(StepUpAction\w+)\s*=\s*"([^"]+)"`)
	consoleCall := regexp.MustCompile(`performPasskeyStepUp\s*\(\s*['"]([^'"]+)['"]`)

	usedConstants := make(map[string]bool)
	actionValues := make(map[string]string)
	serverFiles, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatalf("list API source files: %v", err)
	}
	for _, path := range serverFiles {
		source, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("read %s: %v", path, err)
		}
		for _, match := range identifierCall.FindAllSubmatch(source, -1) {
			usedConstants[string(match[1])] = true
		}
		for _, match := range constantDefinition.FindAllSubmatch(source, -1) {
			actionValues[string(match[1])] = string(match[2])
		}
	}

	consoleActions := make(map[string]bool)
	consoleRoot := filepath.Join(consoleDir, "console", "src")
	err = filepath.WalkDir(consoleRoot, func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.IsDir() {
			return nil
		}
		source, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		for _, match := range consoleCall.FindAllSubmatch(source, -1) {
			consoleActions[string(match[1])] = true
		}
		return nil
	})
	if err != nil {
		t.Fatalf("read console source files: %v", err)
	}

	// exempt lists actions that have no console screen yet; remove an entry when its screen ships.
	exempt := map[string]string{
		"client.disable_require_approval": "no console UI yet",
		"update.ring.create":              "console caller pending",
		"update.ring.update":              "console caller pending",
		"update.ring.delete":              "console caller pending",
		"update.window.create":            "console caller pending",
		"update.window.update":            "console caller pending",
		"update.window.delete":            "console caller pending",
		"bitlocker.key.reveal":            "console UI uses direct stepUpBegin call",
		"shadow_copy.restore":             "console caller pending",
		"exposure.connector.create":       "console caller pending",
		"exposure.connector.update":       "console caller pending",
		"exposure.connector.delete":       "console caller pending",
		"vault.client.cvk_rotate":         "console caller pending",
		"vault.client.member_add":         "members are added from the tray app or browser extension, not the console",
		"settings.pwned_passwords":        "console caller pending",
	}
	for name := range usedConstants {
		action := actionValues[name]
		if action == "" {
			t.Errorf("server step-up action constant %s has no string value", name)
			continue
		}
		if _, ok := exempt[action]; ok {
			continue
		}
		if !consoleActions[action] {
			t.Errorf("server step-up action %q (%s) has no performPasskeyStepUp caller in console/src", action, name)
		}
	}
}
