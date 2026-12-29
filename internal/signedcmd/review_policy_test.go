// SPDX-License-Identifier: AGPL-3.0-only
package signedcmd

import (
	"testing"
	"time"
)

func TestPolicyApplyAndSensitiveActionsRules(t *testing.T) {
	server := DeviceContext{IsServerRole: true}
	cases := []struct {
		name   string
		env    Envelope
		dev    DeviceContext
		admins int
		sigs   int
		delay  time.Duration
	}{
		{"multi policy apply on 1 device needs 2", policyEnv(ActionPolicyApply, 1), DeviceContext{}, 2, 2, 0},
		{"single policy apply on 8 devices is instant", policyEnv(ActionPolicyApply, 8), DeviceContext{}, 1, 1, 0},
		{"single server shadow copy restore delayed", policyEnv(ActionShadowCopyRestore, 1), server, 1, 1, SingleAdminDelay},
		{"single server service restart delayed", policyEnv(ActionServiceRestart, 1), server, 1, 1, SingleAdminDelay},
		{"single server windows update delayed", policyEnv(ActionWindowsUpdateInstall, 1), server, 1, 1, SingleAdminDelay},
		{"multi server firewall rules needs 2", policyEnv(ActionFirewallRules, 1), server, 2, 2, 0},
		{"single workstation firewall rules instant", policyEnv(ActionFirewallRules, 1), DeviceContext{}, 1, 1, 0},
	}
	for _, tc := range cases {
		sigs, delay := RequiredSignaturesPolicy(tc.env, tc.dev, tc.admins)
		if sigs != tc.sigs || delay != tc.delay {
			t.Errorf("%s: got %d signatures and %s delay, want %d and %s", tc.name, sigs, delay, tc.sigs, tc.delay)
		}
	}
}

func TestTrustedAdminCountIgnoresDuplicateKeyIDs(t *testing.T) {
	trust := TrustStore{Roots: []RootAuthenticator{
		{KeyID: "k1", AdminID: "a1"},
		{KeyID: "k1", AdminID: "a2"},
	}}
	if got := TrustedAdminCount(trust); got != 1 {
		t.Fatalf("duplicate key id counted %d admins, want 1", got)
	}
}
