// SPDX-License-Identifier: AGPL-3.0-only
package signedcmd

import (
	"encoding/json"
	"testing"
	"time"
)

func TestBitLockerEnableEnvelopeAcceptsSafeParams(t *testing.T) {
	now := time.Date(2026, 12, 27, 10, 0, 0, 0, time.UTC)
	if !IsAllowedAction(ActionBitLockerEnable) {
		t.Fatalf("bitlocker.enable must be an allowed action")
	}
	for _, params := range []string{
		`{"mount":"C:"}`,
		`{"mount":"d:","encryption_method":"XTS_AES_256","tpm_required":true,"warning_days":7,"recovery_key_escrow":true}`,
	} {
		env := sampleEnvelope(now)
		env.Action = ActionBitLockerEnable
		env.Params = json.RawMessage(params)
		if err := ValidateEnvelope(env); err != nil {
			t.Fatalf("params %s rejected: %v", params, err)
		}
	}
}

func TestBitLockerEnableEnvelopeRejectsUnsafeParams(t *testing.T) {
	now := time.Date(2026, 12, 27, 10, 0, 0, 0, time.UTC)
	for _, params := range []string{
		`{}`,
		`{"mount":"C:\\Windows"}`,
		`{"mount":"C"}`,
		`{"mount":"C:","encryption_method":"ROT13"}`,
		`{"mount":"C:","tpm_required":"yes"}`,
		`{"mount":"C:","warning_days":99}`,
		`{"mount":"C:","warning_days":1.5}`,
		`{"mount":"C:","recovery_key_escrow":false}`,
	} {
		env := sampleEnvelope(now)
		env.Action = ActionBitLockerEnable
		env.Params = json.RawMessage(params)
		if err := ValidateEnvelope(env); err == nil {
			t.Fatalf("params %s were accepted", params)
		}
	}
}
