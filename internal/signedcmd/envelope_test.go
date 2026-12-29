// SPDX-License-Identifier: AGPL-3.0-only
package signedcmd

import (
	"encoding/json"
	"testing"
	"time"
)

func sampleEnvelope(now time.Time) Envelope {
	return Envelope{
		V:              1,
		CommandID:      "11111111-1111-4111-8111-111111111111",
		InstallationID: "22222222-2222-4222-8222-222222222222",
		ClientID:       "33333333-3333-4333-8333-333333333333",
		Targets:        []string{"44444444-4444-4444-8444-444444444444"},
		Action:         ActionFirewallEnable,
		Params:         json.RawMessage(`{"profiles":["domain","private","public"]}`),
		IssuedAt:       now.UTC().Format(time.RFC3339),
		NotBefore:      now.UTC().Format(time.RFC3339),
		ExpiresAt:      now.UTC().Add(10 * time.Minute).Format(time.RFC3339),
		Nonce:          "0123456789abcdef0123456789abcdef",
	}
}

func TestCanonicalizeJSONAndChallengeStability(t *testing.T) {
	in1 := []byte(`{"b":1,"a":{"z":true,"m":2}}`)
	in2 := []byte(`{ "a" : { "m": 2, "z": true }, "b": 1 }`)
	c1, err := CanonicalizeJSON(in1)
	if err != nil {
		t.Fatal(err)
	}
	c2, err := CanonicalizeJSON(in2)
	if err != nil {
		t.Fatal(err)
	}
	want := `{"a":{"m":2,"z":true},"b":1}`
	if string(c1) != want || string(c2) != want {
		t.Fatalf("got (%s, %s), want %s", c1, c2, want)
	}

	now := time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)
	env1 := sampleEnvelope(now)
	env2 := sampleEnvelope(now)
	env2.Signatures = []Signature{{KeyID: "k1", Signature: "sig"}}

	ch1, err := env1.SigningChallenge()
	if err != nil {
		t.Fatal(err)
	}
	ch2, err := env2.SigningChallenge()
	if err != nil {
		t.Fatal(err)
	}
	if ch1 != ch2 {
		t.Fatal("SigningChallenge changed when Signatures were attached")
	}
}

func TestValidateEnvelopeRejectsUnsafeInputs(t *testing.T) {
	now := time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)
	if err := ValidateEnvelope(sampleEnvelope(now)); err != nil {
		t.Fatalf("valid envelope rejected: %v", err)
	}

	cases := []struct {
		name   string
		mutate func(*Envelope)
	}{
		{"wrong version", func(e *Envelope) { e.V = 2 }},
		{"wildcard target", func(e *Envelope) { e.Targets = []string{"*"} }},
		{"empty targets", func(e *Envelope) { e.Targets = nil }},
		{"duplicate target", func(e *Envelope) { e.Targets = append(e.Targets, e.Targets[0]) }},
		{"unknown action", func(e *Envelope) { e.Action = "shell.exec" }},
		{"action TTL over 15m", func(e *Envelope) { e.ExpiresAt = now.Add(16 * time.Minute).Format(time.RFC3339) }},
		{"short nonce", func(e *Envelope) { e.Nonce = "short" }},
		{"non-object params", func(e *Envelope) { e.Params = json.RawMessage(`["a"]`) }},
		{"bad bundle sha", func(e *Envelope) { e.BundleSHA256 = "not-hex" }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			env := sampleEnvelope(now)
			tc.mutate(&env)
			if err := ValidateEnvelope(env); err == nil {
				t.Fatalf("expected %s to be rejected", tc.name)
			}
		})
	}
}
