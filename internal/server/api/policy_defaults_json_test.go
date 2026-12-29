// SPDX-License-Identifier: AGPL-3.0-only
package api

import (
	"encoding/json"
	"testing"
)

func TestDefaultPolicyTemplateSettingsAreValidJSON(t *testing.T) {
	for _, id := range []string{
		"11111111-1111-4111-8111-111111111111", // Ruru Recommended
		"22222222-2222-4222-8222-222222222222", // Ruru Strict
		"33333333-3333-4333-8333-333333333333", // Monitor only
		"44444444-4444-4444-8444-444444444444", // Low
		"55555555-5555-4555-8555-555555555555", // Medium
	} {
		b := DefaultPolicyTemplateSettings(id)
		if !json.Valid(b) {
			t.Errorf("template %s has invalid JSON", id)
		}
	}
}
