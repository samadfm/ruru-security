//go:build !windows

// SPDX-License-Identifier: AGPL-3.0-only
package ipc

import (
	"context"
	"errors"
	"time"
)

// Tier0PipeServer is a no-op stub on non-Windows platforms.
type Tier0PipeServer struct {
	PipeName       string
	SDDL           string
	Timeout        time.Duration
	MaxRequestSize int
	Dispatcher     *Tier0Dispatcher
}

// Start returns ErrUnsupported on non-Windows platforms.
func (s *Tier0PipeServer) Start(_ context.Context) error {
	return errors.ErrUnsupported
}

// Close is a no-op on non-Windows platforms.
func (s *Tier0PipeServer) Close() {}

// ClientOptions configures a Tier 0 pipe client call.
type ClientOptions struct {
	PipeName          string
	ServiceName       string
	ExpectedServerPID uint32
	Timeout           time.Duration
}

// QuerySystemStatus returns ErrUnsupported on non-Windows platforms.
func QuerySystemStatus(_ ClientOptions) (SystemStatus, error) {
	return SystemStatus{}, errors.ErrUnsupported
}

// TriggerQuickScan returns ErrUnsupported on non-Windows platforms.
func TriggerQuickScan(_ ClientOptions) (ScanAck, error) {
	return ScanAck{}, errors.ErrUnsupported
}

// TriggerFullScan returns ErrUnsupported on non-Windows platforms.
func TriggerFullScan(_ ClientOptions) (ScanAck, error) {
	return ScanAck{}, errors.ErrUnsupported
}

// TriggerCustomScan returns ErrUnsupported on non-Windows platforms.
func TriggerCustomScan(_ ClientOptions, _ string) (ScanAck, error) {
	return ScanAck{}, errors.ErrUnsupported
}

// TriggerSignatureUpdate returns ErrUnsupported on non-Windows platforms.
func TriggerSignatureUpdate(_ ClientOptions) (ScanAck, error) {
	return ScanAck{}, errors.ErrUnsupported
}

// ApproveOwnerKey returns ErrUnsupported on non-Windows platforms.
func ApproveOwnerKey(_ ClientOptions, _ string) (OwnerKeyAck, error) {
	return OwnerKeyAck{}, errors.ErrUnsupported
}

// AcceptRemoteConsent returns ErrUnsupported on non-Windows platforms.
func AcceptRemoteConsent(_ ClientOptions, _ string) (RemoteActionAck, error) {
	return RemoteActionAck{}, errors.ErrUnsupported
}

// DenyRemoteConsent returns ErrUnsupported on non-Windows platforms.
func DenyRemoteConsent(_ ClientOptions, _ string) (RemoteActionAck, error) {
	return RemoteActionAck{}, errors.ErrUnsupported
}

// DisconnectRemoteSession returns ErrUnsupported on non-Windows platforms.
func DisconnectRemoteSession(_ ClientOptions) (RemoteActionAck, error) {
	return RemoteActionAck{}, errors.ErrUnsupported
}
