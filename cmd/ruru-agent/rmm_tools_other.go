// SPDX-License-Identifier: AGPL-3.0-only
//go:build !windows

package main

import (
	"context"
	"errors"

	"github.com/ruru-security/ruru/internal/agent/state"
	"github.com/ruru-security/ruru/internal/signedcmd"
)

// executeProcessList is not supported on non-Windows platforms.
func executeProcessList(ctx context.Context, id *state.Identity, dataDir string, env signedcmd.Envelope) (string, error) {
	return "", errors.New("process.list is not supported on this platform")
}

// executeProcessKill is not supported on non-Windows platforms.
func executeProcessKill(ctx context.Context, id *state.Identity, dataDir string, env signedcmd.Envelope) (string, error) {
	return "", errors.New("process.kill is not supported on this platform")
}

// executeServiceList is not supported on non-Windows platforms.
func executeServiceList(ctx context.Context, id *state.Identity, dataDir string, env signedcmd.Envelope) (string, error) {
	return "", errors.New("service.list is not supported on this platform")
}

// executeServiceRestart is not supported on non-Windows platforms.
func executeServiceRestart(ctx context.Context, id *state.Identity, dataDir string, env signedcmd.Envelope) (string, error) {
	return "", errors.New("service.restart is not supported on this platform")
}

// executeEventLogRead is not supported on non-Windows platforms.
func executeEventLogRead(ctx context.Context, id *state.Identity, dataDir string, env signedcmd.Envelope) (string, error) {
	return "", errors.New("eventlog.read is not supported on this platform")
}

// executeFileBrowse is not supported on non-Windows platforms.
func executeFileBrowse(ctx context.Context, id *state.Identity, dataDir string, env signedcmd.Envelope) (string, error) {
	return "", errors.New("file.browse is not supported on this platform")
}
