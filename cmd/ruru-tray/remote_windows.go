//go:build windows

// SPDX-License-Identifier: AGPL-3.0-only
package main

import (
	"fmt"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/ruru-security/ruru/internal/ipc"
)

const (
	wmDrawItem  = 0x002B
	bsOwnerDraw = 0x0000000B
)

type drawItemStruct struct {
	CtlType    uint32
	CtlID      uint32
	ItemID     uint32
	ItemAction uint32
	ItemState  uint32
	HwndItem   windows.Handle
	HDC        windows.Handle
	RcItem     rect
	ItemData   uintptr
}

// remoteScreenTitle returns the plain title for the tray Remote desktop view.
func remoteScreenTitle() string {
	return "Remote desktop"
}

// remoteUnconfiguredMessage returns honest text when no self-hosted relay is configured.
func remoteUnconfiguredMessage() string {
	return "No remote desktop relay is configured for this computer. Contact your IT administrator to set up remote support."
}

// formatRemoteConsentMessage builds the plain-English attended session prompt
// naming both the technician and the Client.
func formatRemoteConsentMessage(req *ipc.RemoteConsentRequest) string {
	if req == nil {
		return ""
	}
	tech := strings.TrimSpace(req.TechnicianName)
	if tech == "" {
		tech = "A technician"
	}
	client := strings.TrimSpace(req.ClientName)
	if client == "" {
		client = "your organisation"
	}
	return fmt.Sprintf("%s from %s is requesting attended remote access to this computer. RustDesk requires both the one-time password and your click on Accept in the RustDesk prompt on screen. Choose Accept or Deny.", tech, client)
}

// formatRemoteActiveMessage builds the banner text while a remote session is active.
func formatRemoteActiveMessage(sess *ipc.RemoteActiveSession) string {
	if sess == nil {
		return ""
	}
	tech := strings.TrimSpace(sess.TechnicianName)
	if tech == "" {
		tech = "A technician"
	}
	client := strings.TrimSpace(sess.ClientName)
	if client == "" {
		client = "your organisation"
	}
	return fmt.Sprintf("Remote session active: %s (%s) is connected. Click Disconnect now to end the session immediately.", tech, client)
}

// shouldPromptRemoteConsent reports whether the tray should automatically open
// the Accept or Deny consent view for a waiting attended session.
func shouldPromptRemoteConsent(st ipc.SystemStatus, lastPromptedSessionID string) bool {
	if st.RemoteDesktop == nil || st.RemoteDesktop.PendingConsent == nil {
		return false
	}
	sid := strings.TrimSpace(st.RemoteDesktop.PendingConsent.SessionID)
	if sid == "" {
		return false
	}
	return sid != strings.TrimSpace(lastPromptedSessionID)
}

// createRedButton creates a Win32 owner-drawn button rendered in red (#DC2626)
// with white text for the Disconnect now control.
func (a *trayApp) createRedButton(label string, x, y, w, h int32, id uintptr, visible bool) windows.Handle {
	cls, _ := windows.UTF16PtrFromString("BUTTON")
	txt, _ := windows.UTF16PtrFromString(label)
	style := uintptr(wsChild | wsTabStop | bsOwnerDraw)
	if visible {
		style |= wsVisible
	}
	// #nosec G103,G115 -- UTF-16 pointers from UTF16PtrFromString and scaled positive coordinates.
	bh, _, _ := procCreateWindowExW.Call(
		0,
		uintptr(unsafe.Pointer(cls)),
		uintptr(unsafe.Pointer(txt)),
		style,
		uintptr(x), uintptr(y), uintptr(w), uintptr(h),
		uintptr(a.hwnd), id, uintptr(a.hInst), 0,
	)
	const wmSetFont = 0x0030
	if bh != 0 && a.fontUI != 0 {
		_, _, _ = procSendMessageW.Call(bh, wmSetFont, uintptr(a.fontUI), 1)
	}
	return windows.Handle(bh)
}

// handleDrawItem paints owner-drawn buttons such as the red Disconnect now button.
func (a *trayApp) handleDrawItem(lParam uintptr) uintptr {
	if lParam == 0 {
		return 0
	}
	var dis drawItemStruct
	// #nosec G103 -- copying Win32 DRAWITEMSTRUCT from lParam into Go-owned struct.
	_, _, _ = procRtlMoveMemory.Call(uintptr(unsafe.Pointer(&dis)), lParam, unsafe.Sizeof(dis))
	if uintptr(dis.CtlID) != cmdIDRemoteDisconnect {
		return 0
	}
	// Red background (#DC2626 -> BGR 0x002626DC), darker red when pressed.
	bg := uint32(0x002626DC)
	if (dis.ItemState & 0x0001) != 0 { // ODS_SELECTED
		bg = 0x001C1CB9
	}
	brush, _, _ := procCreateSolidBrush.Call(uintptr(bg))
	if brush != 0 {
		// #nosec G103 -- dis.RcItem is a valid RECT inside the WM_DRAWITEM struct.
		_, _, _ = procFillRect.Call(uintptr(dis.HDC), uintptr(unsafe.Pointer(&dis.RcItem)), brush)
		_, _, _ = procDeleteObject.Call(brush)
	}
	_, _, _ = procSetBkMode.Call(uintptr(dis.HDC), 1) // TRANSPARENT
	_, _, _ = procSetTextColor.Call(uintptr(dis.HDC), uintptr(0x00FFFFFF))
	if a.fontUI != 0 {
		_, _, _ = procSelectObject.Call(uintptr(dis.HDC), uintptr(a.fontUI))
	}
	label, _ := windows.UTF16PtrFromString("Disconnect now")
	const dtCenterSingle = 0x00000001 | 0x00000004 | 0x00000020 // DT_CENTER | DT_VCENTER | DT_SINGLELINE
	// #nosec G103 -- UTF-16 label pointer and RECT pointer are valid for the duration of DrawTextW.
	_, _, _ = procDrawTextW.Call(uintptr(dis.HDC), uintptr(unsafe.Pointer(label)), ^uintptr(0), uintptr(unsafe.Pointer(&dis.RcItem)), dtCenterSingle)
	return 1
}

func (a *trayApp) paintRemoteTab(hdc windows.Handle, st ipc.SystemStatus, x, y, w int32, colTextMain, colTextMute, colTeal, colRed uint32, scrollPos int32) {
	a.mu.RLock()
	feedback := a.remoteFeedback
	a.mu.RUnlock()

	y -= scrollPos
	a.drawTextWrapped(hdc, a.fontTitle, colTeal, rect{x, y, x + w, y + a.scale(34)}, remoteScreenTitle())
	y += a.scale(42)

	rd := st.RemoteDesktop
	if rd == nil || !rd.Configured {
		a.drawTextWrapped(hdc, a.fontUI, colTextMute, rect{x, y, x + w, y + a.scale(72)}, remoteUnconfiguredMessage())
		return
	}

	// Attended session Accept / Deny consent dialog.
	if rd.PendingConsent != nil {
		a.drawTextWrapped(hdc, a.fontUI, colTextMain, rect{x, y, x + w, y + a.scale(72)}, formatRemoteConsentMessage(rd.PendingConsent))
		y += a.scale(128) // leaves room for Accept / Deny buttons
	}

	// Active session banner above the red Disconnect now button.
	if rd.ActiveSession != nil {
		a.drawTextWrapped(hdc, a.fontUI, colRed, rect{x, y, x + w, y + a.scale(64)}, formatRemoteActiveMessage(rd.ActiveSession))
		y += a.scale(116) // leaves room for red Disconnect now button
	}

	remoteID := strings.TrimSpace(rd.RemoteID)
	if remoteID == "" {
		remoteID = "Waiting for RustDesk client ID"
	}
	otp := strings.TrimSpace(rd.OneTimePassword)
	if otp == "" {
		otp = "Not generated yet"
	}

	a.drawTextWrapped(hdc, a.fontUI, colTextMain, rect{x, y, x + w, y + a.scale(26)}, "Remote ID: "+remoteID)
	y += a.scale(30)
	a.drawTextWrapped(hdc, a.fontUI, colTextMain, rect{x, y, x + w, y + a.scale(26)}, "One-time password (rotates every 10 minutes): "+otp)
	y += a.scale(30)
	a.drawTextWrapped(hdc, a.fontSmall, colTextMute, rect{x, y, x + w, y + a.scale(36)}, "Attended access requires both this password and clicking Accept in the RustDesk prompt on screen.")
	y += a.scale(38)
	if strings.TrimSpace(rd.RelayHost) != "" {
		a.drawTextWrapped(hdc, a.fontSmall, colTextMute, rect{x, y, x + w, y + a.scale(24)}, "Relay server: "+rd.RelayHost)
		y += a.scale(26)
	}
	if strings.TrimSpace(rd.OTPExpiresAt) != "" {
		a.drawTextWrapped(hdc, a.fontSmall, colTextMute, rect{x, y, x + w, y + a.scale(24)}, "Password rotates at: "+rd.OTPExpiresAt)
		y += a.scale(26)
	}
	if feedback != "" {
		a.drawTextWrapped(hdc, a.fontSmall, colTextMute, rect{x, y + a.scale(8), x + w, y + a.scale(48)}, feedback)
	}
}

func (a *trayApp) repositionRemoteControls(layout contentLayout, btnH int32) {
	a.mu.RLock()
	rd := a.status.RemoteDesktop
	a.mu.RUnlock()

	if rd == nil || !rd.Configured {
		return
	}

	curY := a.scale(42)
	if rd.PendingConsent != nil {
		btnW := a.scale(110)
		gap := a.scale(12)
		btnY := curY + a.scale(76)
		if a.btnRemoteAccept != 0 {
			sx, sy, sw, sh := layout.buttonScreenRect(0, btnY, btnW, btnH)
			if sw > 0 && sh > 0 {
				// #nosec G115 -- validated positive screen rect coordinates.
				_, _, _ = procSetWindowPos.Call(uintptr(a.btnRemoteAccept), 0, uintptr(sx), uintptr(sy), uintptr(sw), uintptr(sh), 0x0004|0x0010|0x0040)
				_, _, _ = procShowWindow.Call(uintptr(a.btnRemoteAccept), swShowNormal)
			}
		}
		if a.btnRemoteDeny != 0 {
			sx, sy, sw, sh := layout.buttonScreenRect(btnW+gap, btnY, btnW, btnH)
			if sw > 0 && sh > 0 {
				// #nosec G115 -- validated positive screen rect coordinates.
				_, _, _ = procSetWindowPos.Call(uintptr(a.btnRemoteDeny), 0, uintptr(sx), uintptr(sy), uintptr(sw), uintptr(sh), 0x0004|0x0010|0x0040)
				_, _, _ = procShowWindow.Call(uintptr(a.btnRemoteDeny), swShowNormal)
			}
		}
		curY += a.scale(128)
	}

	if rd.ActiveSession != nil && a.btnRemoteDisconnect != 0 {
		btnW := a.scale(156)
		btnY := curY + a.scale(68)
		sx, sy, sw, sh := layout.buttonScreenRect(0, btnY, btnW, btnH)
		if sw > 0 && sh > 0 {
			// #nosec G115 -- validated positive screen rect coordinates.
			_, _, _ = procSetWindowPos.Call(uintptr(a.btnRemoteDisconnect), 0, uintptr(sx), uintptr(sy), uintptr(sw), uintptr(sh), 0x0004|0x0010|0x0040)
			_, _, _ = procShowWindow.Call(uintptr(a.btnRemoteDisconnect), swShowNormal)
		}
	}
}

func (a *trayApp) triggerRemoteConsent(accept bool) {
	a.mu.Lock()
	var sessionID string
	if a.status.RemoteDesktop != nil && a.status.RemoteDesktop.PendingConsent != nil {
		sessionID = strings.TrimSpace(a.status.RemoteDesktop.PendingConsent.SessionID)
	}
	if sessionID == "" {
		a.remoteFeedback = "No remote session request is waiting."
		a.mu.Unlock()
		a.redrawWindow()
		return
	}
	if accept {
		a.remoteFeedback = "Accepting remote session..."
	} else {
		a.remoteFeedback = "Denying remote session..."
	}
	a.mu.Unlock()
	a.redrawWindow()

	safeGo("remoteConsent", func() {
		opts := ipc.ClientOptions{
			PipeName:    ipc.DefaultUserPipePath,
			ServiceName: "RuruAgent",
			Timeout:     10 * time.Second,
		}
		var ack ipc.RemoteActionAck
		var err error
		if accept {
			ack, err = ipc.AcceptRemoteConsent(opts, sessionID)
		} else {
			ack, err = ipc.DenyRemoteConsent(opts, sessionID)
		}
		a.mu.Lock()
		if err != nil {
			a.remoteFeedback = "Could not update remote session right now."
		} else {
			a.remoteFeedback = ack.Message
		}
		a.mu.Unlock()
		a.wakePoll()
		if a.hwnd != 0 {
			_, _, _ = procPostMessageW.Call(uintptr(a.hwnd), wmStatusUpdated, 0, 0)
		}
	})
}

func (a *trayApp) triggerRemoteDisconnect() {
	a.mu.Lock()
	a.remoteFeedback = "Disconnecting remote session..."
	a.mu.Unlock()
	a.redrawWindow()

	safeGo("remoteDisconnect", func() {
		ack, err := ipc.DisconnectRemoteSession(ipc.ClientOptions{
			PipeName:    ipc.DefaultUserPipePath,
			ServiceName: "RuruAgent",
			Timeout:     10 * time.Second,
		})
		a.mu.Lock()
		if err != nil {
			a.remoteFeedback = "Could not disconnect right now."
		} else {
			a.remoteFeedback = ack.Message
		}
		a.mu.Unlock()
		a.wakePoll()
		if a.hwnd != 0 {
			_, _, _ = procPostMessageW.Call(uintptr(a.hwnd), wmStatusUpdated, 0, 0)
		}
	})
}
