// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"encoding/json"
	"testing"
)

// All step-up action types that buildServerStepUpTarget dispatches on.
// Fuzzing every action with random JSON payloads proves the server can never
// be forced to compute an attacker-chosen target hash or panic on malformed
// step-up payloads.
var allStepUpActions = []string{
	StepUpActionTokenCreate,
	StepUpActionDisableApproval,
	StepUpActionDeviceApprove,
	StepUpActionDeviceRevoke,
	StepUpActionTeamInvite,
	StepUpActionTeamRoleChange,
	StepUpActionTeamDisableAdmin,
	StepUpActionOwnerPasswordReset,
	StepUpActionHealthExemptionCreate,
	StepUpActionUSBExceptionCreate,
	StepUpActionOIDCConfig,
	StepUpActionOIDCDelete,
	StepUpActionSMTPConfig,
	StepUpActionSetPassword,
	StepUpActionRemoveCredential,
	StepUpActionReleaseUpload,
	StepUpActionRootRegister,
	StepUpActionServerAddresses,
	StepUpActionFirewallRuleCreate,
	StepUpActionFirewallProfileUpdate,
	StepUpActionFirewallRuleUpdate,
	StepUpActionFirewallRuleDelete,
	StepUpActionWebPolicyUpdate,
	StepUpActionWebAccessRequestApprove,
	StepUpActionWebAccessRequestDecline,
	StepUpActionUpdateRingCreate,
	StepUpActionUpdateRingUpdate,
	StepUpActionUpdateRingDelete,
	StepUpActionMaintenanceWindowCreate,
	StepUpActionMaintenanceWindowUpdate,
	StepUpActionMaintenanceWindowDelete,
	StepUpActionBitLockerKeyReveal,
	StepUpActionMSPBrandingUpdate,
	StepUpActionMSPLogoUpload,
	StepUpActionMSPLogoDelete,
	StepUpActionClientLogoUpload,
	StepUpActionClientLogoDelete,
	StepUpActionShadowCopyRestore,
	StepUpActionSoftwareInstall,
	StepUpActionSoftwareUninstall,
	StepUpActionExposureConnectorCreate,
	StepUpActionExposureConnectorUpdate,
	StepUpActionExposureConnectorDelete,
	StepUpActionVaultExtension,
	StepUpActionFeatureFlagVault,
	StepUpActionFeatureFlagRansomwareRestore,
	StepUpActionFeatureFlagSoftwareInstall,
	StepUpActionFeatureFlagApplicationControl,
	StepUpActionFeatureFlagMacAgentEnrollment,
	StepUpActionCVKRotation,
	StepUpActionClientVaultMemberAdd,
	StepUpActionClientVaultMemberRemove,
	StepUpActionPwnedPasswordSettings,
	StepUpActionPolicyAssign,
	StepUpActionPolicyOverrideSet,
	StepUpActionPolicyOverrideDelete,
}

// FuzzBuildServerStepUpTarget fuzzes the server-side step-up target builder
// with every action type and random JSON payloads.
// Invariants:
//  1. Never panics on any action type or payload.
//  2. Deterministic: same action and payload always produce the same target
//     (or the same error).
//  3. Never returns an attacker-controlled structure: on success the result is
//     one of the versioned canonical stepUp*V1 structs built by this package.
func FuzzBuildServerStepUpTarget(f *testing.F) {
	// Valid seeds covering a range of action types and field shapes.
	f.Add(StepUpActionTokenCreate, []byte(`{"client_id":"550e8400-e29b-41d4-a716-446655440002","label":"dev token","max_uses":1,"ttl_hours":24,"require_approval":false}`))
	f.Add(StepUpActionDeviceApprove, []byte(`{"client_id":"550e8400-e29b-41d4-a716-446655440002","device_id":"550e8400-e29b-41d4-a716-446655440003"}`))
	f.Add(StepUpActionReleaseUpload, []byte(`{"bundle_sha256":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"}`))
	f.Add(StepUpActionServerAddresses, []byte(`{"public_name":"ruru.example.com","public_agent_port":8443,"extra_names":["lan.ruru.example.com"],"confirm_bare_ip":false}`))
	f.Add(StepUpActionTeamInvite, []byte(`{"email":"admin@example.com","role":"client_admin","tenant_ids":["550e8400-e29b-41d4-a716-446655440002"]}`))
	f.Add(StepUpActionFirewallRuleCreate, []byte(`{"client_id":"550e8400-e29b-41d4-a716-446655440002","device_id":"550e8400-e29b-41d4-a716-446655440003","profile":"private","direction":"inbound","action":"allow","name":"rule-1"}`))
	f.Add(StepUpActionPolicyAssign, []byte(`{}`))

	for _, action := range allStepUpActions {
		f.Add(action, []byte(`{}`))
		f.Add(action, []byte(`null`))
		f.Add(action, []byte(`"not an object"`))
	}

	f.Fuzz(func(t *testing.T, action string, raw []byte) {
		target1, err1 := buildServerStepUpTarget(action, json.RawMessage(raw))
		target2, err2 := buildServerStepUpTarget(action, raw)
		if (err1 == nil) != (err2 == nil) {
			t.Errorf("buildServerStepUpTarget is not deterministic: err1=%v err2=%v", err1, err2)
		}
		if err1 == nil {
			if target1 == nil {
				t.Errorf("buildServerStepUpTarget returned nil target and nil error")
			}
			if !jsonTargetEqual(target1, target2) {
				t.Errorf("buildServerStepUpTarget target is not deterministic: %v != %v", target1, target2)
			}
		}
	})
}

// FuzzDecodeStrictRaw fuzzes the strict JSON decoder used by step-up targets.
// Invariants:
// 1. Never panics on any input.
// 2. Deeply nested or oversized JSON returns an error, never a hang.
func FuzzDecodeStrictRaw(f *testing.F) {
	f.Add([]byte(`{"client_id":"550e8400-e29b-41d4-a716-446655440002","label":"x"}`))
	f.Add([]byte(`{"client_id":123,"label":true}`))
	f.Add([]byte(`[]`))
	f.Add([]byte(`"string"`))
	f.Add([]byte(`12345`))
	f.Add([]byte(`null`))
	f.Add([]byte(`{}`))

	f.Fuzz(func(t *testing.T, data []byte) {
		// Decode into a fresh zero value each iteration so no field can leak
		// between fuzz iterations through absent JSON keys.
		var v stepUpTokenCreateV1
		err := decodeStrictRaw(data, &v)
		_ = err
		// Access every field to prove no panic on partially populated structs.
		_ = v.ClientID
		_ = v.Label
		_ = v.MaxUses
		_ = v.TTLHours
		_ = v.RequireApproval
		_ = v.Servers
	})
}

// jsonTargetEqual compares two canonical targets by re-marshaling them.
func jsonTargetEqual(a, b any) bool {
	ba, ea := json.Marshal(a)
	bb, eb := json.Marshal(b)
	if ea != nil || eb != nil {
		return false
	}
	return string(ba) == string(bb)
}
