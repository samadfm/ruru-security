//go:build windows

// SPDX-License-Identifier: AGPL-3.0-only
package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	mbOK              = 0x00000000
	mbIconError       = 0x00000010
	mbIconInformation = 0x00000040
)

var (
	modUser32       = windows.NewLazySystemDLL("user32.dll")
	procMessageBoxW = modUser32.NewProc("MessageBoxW")
)

// isProcessElevated reports whether the current Windows process token is elevated.
func isProcessElevated() bool {
	return windows.GetCurrentProcessToken().IsElevated()
}

// buildShellExecuteArgs quotes os.Args[1:] safely for Windows ShellExecuteW.
func buildShellExecuteArgs(args []string) string {
	if len(args) == 0 {
		return ""
	}
	quoted := make([]string, 0, len(args))
	for _, a := range args {
		quoted = append(quoted, windows.EscapeArg(a))
	}
	return strings.Join(quoted, " ")
}

// relaunchElevated invokes ShellExecuteW with verb "runas" so Windows shows the
// UAC prompt and re-runs exePath with the exact same arguments.
func relaunchElevated(exePath string, args []string) error {
	verbPtr, err := windows.UTF16PtrFromString("runas")
	if err != nil {
		return err
	}
	exePtr, err := windows.UTF16PtrFromString(exePath)
	if err != nil {
		return err
	}
	argsStr := buildShellExecuteArgs(args)
	var argsPtr *uint16
	if argsStr != "" {
		argsPtr, err = windows.UTF16PtrFromString(argsStr)
		if err != nil {
			return err
		}
	}
	dirPtr, err := windows.UTF16PtrFromString(filepath.Dir(exePath))
	if err != nil {
		return err
	}
	return windows.ShellExecute(0, verbPtr, exePtr, argsPtr, dirPtr, windows.SW_SHOWNORMAL)
}

// showMessageBox displays a native Windows MessageBoxW dialog so double-clicked
// users always see the final success or error message before the console closes.
func showMessageBox(title, body string, flags uint32) {
	tPtr, err := windows.UTF16PtrFromString(title)
	if err != nil {
		return
	}
	bPtr, err := windows.UTF16PtrFromString(body)
	if err != nil {
		return
	}
	// #nosec G103 -- passing UTF-16 string pointers to Win32 MessageBoxW.
	_, _, _ = procMessageBoxW.Call(0, uintptr(unsafe.Pointer(bPtr)), uintptr(unsafe.Pointer(tPtr)), uintptr(flags))
}

// friendlyErrorMessage converts a technical install error into one plain-English
// sentence plus actionable next steps for a non-technical PC owner.
func friendlyErrorMessage(err error) string {
	if err == nil {
		return ""
	}
	msg := strings.ToLower(err.Error())
	switch {
	case errors.Is(err, windows.ERROR_CANCELLED):
		return "Ruru needs administrator rights to install. Run the installer again and choose Yes when Windows asks for permission."
	case strings.Contains(msg, "http 404") || strings.Contains(msg, "not found") || strings.Contains(msg, "expired"):
		return "This installer link has expired or reached its device limit. Ask your IT administrator for a new installer from the Ruru console."
	case strings.Contains(msg, "http 429") || strings.Contains(msg, "too many"):
		return "Too many failed installer attempts came from this network. Wait an hour or ask your IT administrator for help."
	case strings.Contains(msg, "connect") || strings.Contains(msg, "tls") || strings.Contains(msg, "dial") || strings.Contains(msg, "timeout"):
		return "Could not reach the Ruru server. Check that this computer is connected to your office network and try again."
	case strings.Contains(msg, "sha-256"):
		return "The downloaded file did not pass the security check. Try running the installer again or contact your IT administrator."
	case strings.Contains(msg, "configuration") || strings.Contains(msg, "filename"):
		return "This installer file is missing its connection details. Download a fresh installer directly from the Ruru console without renaming it."
	default:
		return fmt.Sprintf("Ruru could not finish installing (%s). Check that this computer can reach the server, or ask for a new installer if this one expired.", err.Error())
	}
}

func notifyAndExit(noGUI bool, title, body string, isErr bool) {
	if isErr {
		fmt.Fprintln(os.Stderr, body)
		if !noGUI {
			showMessageBox(title, body, mbOK|mbIconError)
		}
		os.Exit(1)
	}
	fmt.Println(body)
	if !noGUI {
		showMessageBox(title, body, mbOK|mbIconInformation)
	}
}
