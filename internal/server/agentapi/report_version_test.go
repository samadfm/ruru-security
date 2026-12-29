// SPDX-License-Identifier: AGPL-3.0-only

package agentapi

import (
	"encoding/json"
	"testing"
)

func TestReportDecodesAgentVersion(t *testing.T) {
	const version = "0.1.0-dev"
	var rep Report
	if err := json.Unmarshal([]byte(`{"agent_version":"`+version+`"}`), &rep); err != nil {
		t.Fatal(err)
	}
	if rep.AgentVersion != version {
		t.Fatalf("agent version = %q, want %q", rep.AgentVersion, version)
	}
}
