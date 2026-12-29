// SPDX-License-Identifier: AGPL-3.0-only
package signedcmd

import (
	"encoding/json"
	"testing"
	"time"
)

func TestServiceRestartEnvelopeRejectsProtectedAndWildcardNames(t *testing.T) {
	now := time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)
	for _, bad := range []string{"WinDefend", "RuruAgent", "*", "Spool?er", "a/b", "BFE"} {
		env := sampleEnvelope(now)
		env.Action = ActionServiceRestart
		env.Params = json.RawMessage(`{"service_name":"` + bad + `"}`)
		if err := ValidateEnvelope(env); err == nil {
			t.Fatalf("service name %q was accepted", bad)
		}
	}
	env := sampleEnvelope(now)
	env.Action = ActionServiceRestart
	env.Params = json.RawMessage(`{"service_name":"Spooler"}`)
	if err := ValidateEnvelope(env); err != nil {
		t.Fatalf("Spooler rejected: %v", err)
	}
}

func TestProcessKillDenylistCoversCriticalProcesses(t *testing.T) {
	for _, name := range []string{"svchost.exe", "lsass.exe", "dwm.exe", "securityhealthservice.exe", "ruru-tray.exe"} {
		if !ProcessKillDenylist[name] {
			t.Fatalf("%s must be protected", name)
		}
	}
}
