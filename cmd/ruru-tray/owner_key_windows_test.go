//go:build windows

// SPDX-License-Identifier: AGPL-3.0-only
package main

import (
	"strings"
	"testing"

	"github.com/ruru-security/ruru/internal/ipc"
)

func TestOwnerKeyTrayScreenContractAndLayout(t *testing.T) {
	title := ownerKeyScreenTitle()
	if title != "Approve owner key" {
		t.Fatalf("title = %q, want %q", title, "Approve owner key")
	}

	sentence := ownerKeyScreenSentence()
	if sentence == "" {
		t.Fatal("expected non-empty explanation sentence")
	}
	// Must be one sentence and never contain key material or SPKI markers.
	if strings.Count(sentence, ".") != 1 {
		t.Fatalf("explanation must be one sentence, got: %q", sentence)
	}
	for _, forbidden := range []string{"BEGIN PUBLIC KEY", "MFkw", "SPKI", "sha256", "fingerprint"} {
		if strings.Contains(strings.ToLower(sentence), strings.ToLower(forbidden)) {
			t.Fatalf("explanation must not mention key material %q: %q", forbidden, sentence)
		}
	}

	// Visible buttons for tabOwnerKey must be strictly Approve and Not now.
	btns := visibleButtonsForTab(tabOwnerKey, false)
	if len(btns) != 2 || !btns[cmdIDOwnerKeyApprove] || !btns[cmdIDOwnerKeyNotNow] {
		t.Fatalf("visibleButtonsForTab(tabOwnerKey) = %v, want Approve and Not now only", btns)
	}

	// Content height and layout at 100% and 150% DPI.
	scale100 := func(v int32) int32 { return v }
	scale150 := func(v int32) int32 { return (v * 3) / 2 }
	h100 := calculateContentHeight(tabOwnerKey, 0, 0, scale100)
	h150 := calculateContentHeight(tabOwnerKey, 0, 0, scale150)
	if h100 <= 0 || h150 <= h100 {
		t.Fatalf("content heights invalid: 100%%=%d 150%%=%d", h100, h150)
	}
	layout := computeContentLayout(720, 540, scale100, tabOwnerKey, h100, 0)
	if layout.btnOwnerKeyY <= 0 {
		t.Fatalf("btnOwnerKeyY = %d, want > 0", layout.btnOwnerKeyY)
	}

	// Prompt gating: only prompts when pending and not dismissed.
	const reqID = "11111111-1111-4111-8111-111111111111"
	if shouldPromptOwnerKey(ipc.SystemStatus{}, "") {
		t.Fatal("must not prompt when OwnerKeyApproval is nil")
	}
	st := ipc.SystemStatus{
		OwnerKeyApproval: &ipc.OwnerKeyApprovalPending{RequestID: reqID},
	}
	if !shouldPromptOwnerKey(st, "") {
		t.Fatal("expected prompt when approval is pending and not dismissed")
	}
	if shouldPromptOwnerKey(st, reqID) {
		t.Fatal("must not prompt when request was dismissed with Not now")
	}
}
