//go:build windows

// SPDX-License-Identifier: AGPL-3.0-only
package main

import (
	"strings"
	"time"

	"golang.org/x/sys/windows"

	"github.com/ruru-security/ruru/internal/ipc"
)

// ownerKeyScreenTitle returns the plain screen title for the tray owner key
// approval screen.
func ownerKeyScreenTitle() string {
	return "Approve owner key"
}

// ownerKeyScreenSentence returns the single plain sentence explaining what the
// owner key approval does. Keys are never placed on screen.
func ownerKeyScreenSentence() string {
	return "Your organisation owner wants to link their passkey to this computer so signed actions can run."
}

// shouldPromptOwnerKey reports whether the tray should display the Approve
// owner key screen for the pending request in st.
func shouldPromptOwnerKey(st ipc.SystemStatus, dismissedReqID string) bool {
	if st.OwnerKeyApproval == nil {
		return false
	}
	reqID := strings.TrimSpace(st.OwnerKeyApproval.RequestID)
	if reqID == "" {
		return false
	}
	return reqID != strings.TrimSpace(dismissedReqID)
}

func (a *trayApp) paintOwnerKeyTab(hdc windows.Handle, x, y, w int32, colTextMain, colTextMute, colTeal uint32, scrollPos int32) {
	a.mu.RLock()
	feedback := a.ownerKeyFeedback
	a.mu.RUnlock()

	y -= scrollPos
	a.drawTextWrapped(hdc, a.fontTitle, colTeal, rect{x, y, x + w, y + a.scale(34)}, ownerKeyScreenTitle())
	y += a.scale(42)
	a.drawTextWrapped(hdc, a.fontUI, colTextMain, rect{x, y, x + w, y + a.scale(64)}, ownerKeyScreenSentence())
	if feedback != "" {
		a.drawTextWrapped(hdc, a.fontSmall, colTextMute, rect{x, y + a.scale(124), x + w, y + a.scale(160)}, feedback)
	}
}

func (a *trayApp) triggerApproveOwnerKey() {
	a.mu.Lock()
	var reqID string
	if a.status.OwnerKeyApproval != nil {
		reqID = strings.TrimSpace(a.status.OwnerKeyApproval.RequestID)
	}
	if reqID == "" {
		a.ownerKeyFeedback = "No owner key approval request is waiting."
		a.mu.Unlock()
		a.redrawWindow()
		return
	}
	a.ownerKeyFeedback = "Approving owner key..."
	a.mu.Unlock()
	a.redrawWindow()

	safeGo("approveOwnerKey", func() {
		ack, err := ipc.ApproveOwnerKey(ipc.ClientOptions{
			PipeName:    ipc.DefaultUserPipePath,
			ServiceName: "RuruAgent",
			Timeout:     12 * time.Second,
		}, reqID)
		a.mu.Lock()
		if err != nil {
			a.ownerKeyFeedback = "Could not approve right now. Try again in a moment."
		} else if ack.Approved {
			a.ownerKeyFeedback = ""
			a.activeTab = tabStatus
			a.status.OwnerKeyApproval = nil
		}
		a.mu.Unlock()
		a.wakePoll()
		if a.hwnd != 0 {
			_, _, _ = procPostMessageW.Call(uintptr(a.hwnd), wmStatusUpdated, 0, 0)
		}
	})
}

func (a *trayApp) dismissOwnerKeyPrompt() {
	a.mu.Lock()
	if a.status.OwnerKeyApproval != nil {
		a.dismissedOwnerKeyReqID = strings.TrimSpace(a.status.OwnerKeyApproval.RequestID)
	}
	a.ownerKeyFeedback = ""
	a.mu.Unlock()
	a.switchTab(tabStatus)
}
