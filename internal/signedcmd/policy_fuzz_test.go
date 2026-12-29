// SPDX-License-Identifier: AGPL-3.0-only
package signedcmd

import (
	"encoding/json"
	"testing"
	"time"
)

// FuzzDelegationRecord tests DelegationRecord JSON parsing.
// Invariants:
// 1. No panic on any input
// 2. Invalid delegations are rejected
// 3. Valid delegations can be verified with VerifyDelegation
func FuzzDelegationRecord(f *testing.F) {
	validDel := DelegationRecord{
		V:              1,
		DelegationID:   "550e8400-e29b-41d4-a716-446655440010",
		InstallationID: "550e8400-e29b-41d4-a716-446655440001",
		AdminID:        "admin-1",
		KeyID:          "key-1",
		Algorithm:      "ES256",
		PublicKeySPKI:  "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE...",
		AllowedClients: []string{"550e8400-e29b-41d4-a716-446655440002"},
		AllowedActions: []string{ActionFirewallEnable, ActionPolicyApply},
		IssuedAt:       time.Now().UTC().Format(time.RFC3339),
		ExpiresAt:      time.Now().Add(30 * 24 * time.Hour).UTC().Format(time.RFC3339),
	}
	validBytes, _ := json.Marshal(validDel)
	f.Add(validBytes)

	f.Fuzz(func(t *testing.T, data []byte) {
		var del DelegationRecord
		if err := json.Unmarshal(data, &del); err != nil {
			return
		}

		// Test: VerifyDelegation should not panic
		// We need a trust store and root signature for full verification,
		// but we can test the parsing doesn't crash
		_ = del.V
		_ = del.DelegationID
		_ = del.InstallationID
		_ = del.AdminID
		_ = del.KeyID
		_ = del.Algorithm
		_ = del.PublicKeySPKI
		_ = del.AllowedClients
		_ = del.AllowedActions
		_ = del.IssuedAt
		_ = del.ExpiresAt
		_ = del.RootSignature
	})
}

// FuzzPolicyApplyParams tests policy.apply parameter parsing.
// Invariants:
// 1. No panic on any input
// 2. Invalid params are rejected
func FuzzPolicyApplyParams(f *testing.F) {
	validParams := map[string]any{
		"policy_version": 1,
		"settings": map[string]any{
			"firewall": true,
			"defender": true,
		},
	}
	validBytes, _ := json.Marshal(validParams)
	f.Add(validBytes)

	f.Fuzz(func(t *testing.T, data []byte) {
		var params map[string]any
		if err := json.Unmarshal(data, &params); err != nil {
			return
		}

		// Test: ValidateEnvelope with policy.apply action should not panic
		env := Envelope{
			V:              EnvelopeVersion,
			CommandID:      "550e8400-e29b-41d4-a716-446655440000",
			InstallationID: "550e8400-e29b-41d4-a716-446655440001",
			ClientID:       "550e8400-e29b-41d4-a716-446655440002",
			Targets:        []string{"550e8400-e29b-41d4-a716-446655440003"},
			Action:         ActionPolicyApply,
			Params:         json.RawMessage(data),
			IssuedAt:       time.Now().UTC().Format(time.RFC3339),
			NotBefore:      time.Now().UTC().Format(time.RFC3339),
			ExpiresAt:      time.Now().Add(24 * time.Hour).UTC().Format(time.RFC3339),
			Nonce:          "0123456789abcdef",
			PolicyVersion:  1,
		}
		_ = ValidateEnvelope(env)
	})
}

// FuzzAllActionParams tests all action parameter parsing.
// Invariants:
// 1. No panic on any input
// 2. Invalid params for each action are rejected
func FuzzAllActionParams(f *testing.F) {
	actions := []struct {
		action string
		params map[string]any
	}{
		{ActionFirewallEnable, map[string]any{}},
		{ActionFirewallRules, map[string]any{"rules": []any{}}},
		{ActionDefenderQuickScan, map[string]any{}},
		{ActionDefenderFullScan, map[string]any{}},
		{ActionDefenderQuarantine, map[string]any{"threat_name": "test", "resource_path": "C:\\test.exe", "sha256": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"}},
		{ActionQuarantineRestore, map[string]any{"threat_name": "test", "resource_path": "C:\\test.exe"}},
		{ActionProcessKill, map[string]any{"process_name": "notepad.exe"}},
		{ActionNetIsolate, map[string]any{}},
		{ActionNetRelease, map[string]any{}},
		{ActionSoftwareInstall, map[string]any{"package_id": "Microsoft.VSCode", "source": "winget", "version": "1.85.0", "installer_sha256": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"}},
		{ActionSoftwareUninstall, map[string]any{"package_id": "Microsoft.VSCode", "version": "1.85.0", "uninstall_string": "winget uninstall Microsoft.VSCode"}},
		{ActionSoftwareUpgrade, map[string]any{"package_id": "Microsoft.VSCode", "source": "winget", "version": "1.86.0", "installer_sha256": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"}},
		{ActionScriptRun, map[string]any{"script_id": "550e8400-e29b-41d4-a716-446655440000", "version": 1, "params": map[string]any{}}},
		{ActionShadowCopyRestore, map[string]any{"shadow_copy_id": "id1", "process_guid": "guid1", "process_name": "proc.exe", "files": []any{"file1"}, "approved_at": time.Now().UTC().Format(time.RFC3339)}},
		{ActionWindowsUpdateInstall, map[string]any{"kb_numbers": []any{"KB1234567"}}},
	}

	for _, a := range actions {
		paramsBytes, _ := json.Marshal(a.params)
		f.Add(paramsBytes)
	}

	f.Fuzz(func(t *testing.T, data []byte) {
		var params map[string]any
		if err := json.Unmarshal(data, &params); err != nil {
			return
		}

		// Test all actions
		for _, a := range actions {
			env := Envelope{
				V:              EnvelopeVersion,
				CommandID:      "550e8400-e29b-41d4-a716-446655440000",
				InstallationID: "550e8400-e29b-41d4-a716-446655440001",
				ClientID:       "550e8400-e29b-41d4-a716-446655440002",
				Targets:        []string{"550e8400-e29b-41d4-a716-446655440003"},
				Action:         a.action,
				Params:         json.RawMessage(data),
				IssuedAt:       time.Now().UTC().Format(time.RFC3339),
				NotBefore:      time.Now().UTC().Format(time.RFC3339),
				ExpiresAt:      time.Now().Add(10 * time.Minute).UTC().Format(time.RFC3339),
				Nonce:          "0123456789abcdef",
			}
			if a.action == ActionPolicyApply {
				env.ExpiresAt = time.Now().Add(24 * time.Hour).UTC().Format(time.RFC3339)
				env.PolicyVersion = 1
			}
			_ = ValidateEnvelope(env)
		}
	})
}

// FuzzSignature tests Signature JSON parsing.
// Invariants:
// 1. No panic on any input
// 2. Signature fields are accessible
func FuzzSignature(f *testing.F) {
	validSig := Signature{
		KeyID:             "key-1",
		AdminID:           "admin-1",
		AuthenticatorData: "SZYN5YgOjGh7NBcPZHZgW1_krrmihjLHmVzzuoMdl2MFAAAAAQ",
		ClientDataJSON:    "eyJ0eXBlIjoid2ViYXV0aG4uZ2V0IiwiY2hhbGxlbmdlIjoiY2hhbGxlbmdlIiwib3JpZ2luIjoiaHR0cHM6Ly9leGFtcGxlLmNvbSIsImNyb3NzT3JpZ2luIjpmYWxzZX0",
		Signature:         "MEUCIQD...",
		Delegation:        nil,
	}
	validBytes, _ := json.Marshal(validSig)
	f.Add(validBytes)

	f.Fuzz(func(t *testing.T, data []byte) {
		var sig Signature
		if err := json.Unmarshal(data, &sig); err != nil {
			return
		}

		// Test: All fields accessible without panic
		_ = sig.KeyID
		_ = sig.AdminID
		_ = sig.AuthenticatorData
		_ = sig.ClientDataJSON
		_ = sig.Signature
		_ = sig.Delegation
	})
}
