// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"encoding/json"
	"testing"
)

func TestAgentVersionSnapshotAndDeviceJSON(t *testing.T) {
	const version = "0.1.0-dev"

	snapshotJSON, err := json.Marshal(snapshot{AgentVersion: version})
	if err != nil {
		t.Fatal(err)
	}
	var stored snapshot
	if err := json.Unmarshal(snapshotJSON, &stored); err != nil {
		t.Fatal(err)
	}
	if stored.AgentVersion != version {
		t.Fatalf("snapshot agent_version = %q, want %q", stored.AgentVersion, version)
	}

	deviceJSON, err := json.Marshal(Device{AgentVersion: stored.AgentVersion})
	if err != nil {
		t.Fatal(err)
	}
	var device map[string]any
	if err := json.Unmarshal(deviceJSON, &device); err != nil {
		t.Fatal(err)
	}
	if device["agent_version"] != version {
		t.Fatalf("API agent_version = %v, want %q", device["agent_version"], version)
	}
}
