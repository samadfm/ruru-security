// SPDX-License-Identifier: AGPL-3.0-only
package signedcmd

import (
	"fmt"
	"testing"
	"time"
)

func policyEnv(action string, targets int) Envelope {
	ts := make([]string, targets)
	for i := range ts {
		ts[i] = fmt.Sprintf("dev-%d", i)
	}
	return Envelope{Action: action, Targets: ts}
}

func TestRequiredSignaturesPolicy(t *testing.T) {
	server := DeviceContext{IsServerRole: true}
	approved := DeviceContext{ScriptApproved: true}
	cases := []struct {
		name   string
		env    Envelope
		dev    DeviceContext
		admins int
		sigs   int
		delay  time.Duration
	}{
		{"no admins fails closed", policyEnv(ActionSoftwareInstall, 1), DeviceContext{}, 0, 2, 0},
		{"single install", policyEnv(ActionSoftwareInstall, 1), DeviceContext{}, 1, 1, 0},
		{"single uninstall", policyEnv(ActionSoftwareUninstall, 5), DeviceContext{}, 1, 1, 0},
		{"single ad hoc script is delayed", policyEnv(ActionScriptRun, 1), DeviceContext{}, 1, 1, SingleAdminDelay},
		{"single approved script is instant", policyEnv(ActionScriptRun, 1), approved, 1, 1, 0},
		{"single 6 targets delayed", policyEnv(ActionSoftwareInstall, 6), DeviceContext{}, 1, 1, SingleAdminDelay},
		{"single server delayed", policyEnv(ActionSoftwareInstall, 1), server, 1, 1, SingleAdminDelay},
		{"single server process kill delayed", policyEnv(ActionProcessKill, 1), server, 1, 1, SingleAdminDelay},
		{"single workstation process kill instant", policyEnv(ActionProcessKill, 1), DeviceContext{}, 1, 1, 0},
		{"multi install one signature", policyEnv(ActionSoftwareInstall, 5), DeviceContext{}, 2, 1, 0},
		{"multi quarantine restore one signature", policyEnv(ActionQuarantineRestore, 1), DeviceContext{}, 3, 1, 0},
		{"multi approved script one signature", policyEnv(ActionScriptRun, 1), approved, 2, 1, 0},
		{"multi ad hoc script two", policyEnv(ActionScriptRun, 1), DeviceContext{}, 2, 2, 0},
		{"multi uninstall two", policyEnv(ActionSoftwareUninstall, 1), DeviceContext{}, 2, 2, 0},
		{"multi 6 targets two", policyEnv(ActionSoftwareInstall, 6), DeviceContext{}, 2, 2, 0},
		{"multi server two", policyEnv(ActionSoftwareInstall, 1), server, 2, 2, 0},
		{"multi critical infra net isolate two", policyEnv(ActionNetIsolate, 1), DeviceContext{IsCriticalInfra: true}, 2, 2, 0},
		{"multi plain action one", policyEnv(ActionFirewallEnable, 1), DeviceContext{}, 2, 1, 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			sigs, delay := RequiredSignaturesPolicy(tc.env, tc.dev, tc.admins)
			if sigs != tc.sigs || delay != tc.delay {
				t.Fatalf("got %d signatures and delay %s, want %d and %s", sigs, delay, tc.sigs, tc.delay)
			}
			if sigs >= 2 && delay != 0 {
				t.Fatal("a delay must never be combined with 2 signatures")
			}
		})
	}
}

func TestTrustedAdminCountCountsDistinctAdmins(t *testing.T) {
	trust := TrustStore{Roots: []RootAuthenticator{
		{KeyID: "k1", AdminID: "a1"},
		{KeyID: "k2", AdminID: "a1"},
		{KeyID: "k3", AdminID: "a2"},
	}}
	if got := TrustedAdminCount(trust); got != 2 {
		t.Fatalf("TrustedAdminCount = %d, want 2 (two keys of one admin count once)", got)
	}
	if TrustedAdminCount(TrustStore{}) != 0 {
		t.Fatal("empty trust store must count 0 admins")
	}
}

func TestSignedDelayIsInsideValidityWindow(t *testing.T) {
	now := time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)
	env := sampleEnvelope(now)
	env.NotBefore = now.Add(SingleAdminDelay).Format(time.RFC3339)
	env.ExpiresAt = now.Add(SingleAdminDelay + 10*time.Minute).Format(time.RFC3339)
	if err := ValidateEnvelope(env); err != nil {
		t.Fatalf("a 15 minute signed delay with a 10 minute window must be valid: %v", err)
	}
	env.NotBefore = now.Add(2 * time.Hour).Format(time.RFC3339)
	env.ExpiresAt = now.Add(2*time.Hour + time.Minute).Format(time.RFC3339)
	if err := ValidateEnvelope(env); err == nil {
		t.Fatal("a delay beyond the maximum must be rejected")
	}
}
