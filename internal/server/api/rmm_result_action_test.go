// SPDX-License-Identifier: AGPL-3.0-only
package api

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/ruru-security/ruru/internal/signedcmd"
)

// Each RMM result must say which action produced it, so the console can show
// process, service and event log output on their own tabs.
func TestRMMResultsCarryAction(t *testing.T) {
	ctx := context.Background()
	now := time.Now().UTC()
	st := NewMemStore()
	const (
		clientID = "33333333-3333-4333-8333-333333333333"
		deviceID = "44444444-4444-4444-8444-444444444444"
	)
	cases := map[string]string{
		"11111111-1111-4111-8111-111111111111": signedcmd.ActionProcessList,
		"22222222-2222-4222-8222-222222222222": signedcmd.ActionServiceList,
	}
	for id, action := range cases {
		env := signedcmd.Envelope{
			V: 1, CommandID: id, ClientID: clientID, Targets: []string{deviceID},
			Action: action, Params: json.RawMessage(`{}`),
			IssuedAt: now.Format(time.RFC3339), NotBefore: now.Format(time.RFC3339),
			ExpiresAt: now.Add(10 * time.Minute).Format(time.RFC3339),
			Nonce:     "0123456789abcdef0123456789abcdef",
		}
		if _, err := st.CreateSignedCommand(ctx, SignedCommandRecord{
			CommandID: id, ClientID: clientID, Action: action, Targets: env.Targets,
			Envelope: env, RequiredSignatures: 1, CreatedAt: now, ExpiresAt: now.Add(10 * time.Minute),
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := st.AddCommandSignature(ctx, clientID, id, signedcmd.Signature{KeyID: "root-" + id[:2]}); err != nil {
			t.Fatal(err)
		}
		if err := st.RecordCommandResult(ctx, CommandResultRecord{
			CommandID: id, ClientID: clientID, DeviceID: deviceID, Status: "executed", Detail: "ok " + action,
		}); err != nil {
			t.Fatal(err)
		}
	}
	got, err := st.ListRMMCommandResults(ctx, clientID, deviceID, 10)
	if err != nil || len(got) != 2 {
		t.Fatalf("ListRMMCommandResults = (%+v, %v)", got, err)
	}
	for _, r := range got {
		if r.Action != cases[r.CommandID] {
			t.Fatalf("result %s has action %q, want %q", r.CommandID, r.Action, cases[r.CommandID])
		}
	}
}
