// SPDX-License-Identifier: AGPL-3.0-only
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/ruru-security/ruru/internal/agent/state"
	"github.com/ruru-security/ruru/internal/signedcmd"
)

// BitLockerEnableParams matches the signed command params for bitlocker.enable.
type BitLockerEnableParams struct {
	Mount            string `json:"mount"`
	EncryptionMethod string `json:"encryption_method,omitempty"`
	TPMRequired      bool   `json:"tpm_required,omitempty"`
}

// bitlockerVolume is the state of one volume before encryption starts.
type bitlockerVolume struct {
	FullyDecrypted bool
	ProtectionOn   bool
	IsOSVolume     bool
}

// bitlockerOps is the part of BitLocker that touches the machine. Windows has a
// real implementation; the control flow around it is tested with a fake.
type bitlockerOps interface {
	Status(ctx context.Context, mount string) (bitlockerVolume, error)
	// Enable starts encryption with a recovery password protector (plus a TPM
	// protector on the system drive) and returns that recovery password.
	Enable(ctx context.Context, mount, method string, vol bitlockerVolume, tpmRequired bool) (keyID, recoveryPassword string, err error)
	// Disable removes BitLocker from the volume again.
	Disable(ctx context.Context, mount string) error
}

type bitlockerKeyUploader func(ctx context.Context, mount, keyID, recoveryPassword string) error

var (
	bitlockerMountPattern    = regexp.MustCompile(`^[A-Za-z]:$`)
	recoveryPasswordPattern  = regexp.MustCompile(`[0-9]{6}(?:-[0-9]{6}){7}`)
	bitlockerUploadAttempts  = 3
	bitlockerUploadRetryWait = 2 * time.Second
)

// redactRecoveryPassword removes anything shaped like a recovery password.
func redactRecoveryPassword(s string) string {
	return recoveryPasswordPattern.ReplaceAllString(s, "[redacted]")
}

// runBitLockerEnable turns BitLocker on for one drive and stores the recovery
// key on the server. If the key cannot be stored, BitLocker is turned off again
// so that no drive is left encrypted with a key that only exists on the PC.
// The recovery password never appears in the returned text or error.
func runBitLockerEnable(ctx context.Context, ops bitlockerOps, upload bitlockerKeyUploader, params BitLockerEnableParams) (string, error) {
	if ops == nil {
		return "", errors.New("bitlocker.enable is not supported on this platform")
	}
	if upload == nil {
		return "", errors.New("bitlocker.enable needs a connection to the server to store the recovery key")
	}
	if !bitlockerMountPattern.MatchString(params.Mount) {
		return "", errors.New("bitlocker.enable requires a drive letter such as C")
	}
	mount := strings.ToUpper(params.Mount)
	method := params.EncryptionMethod
	if method == "" {
		method = "XTS_AES_256"
	}

	vol, err := ops.Status(ctx, mount)
	if err != nil {
		return "", fmt.Errorf("read BitLocker status of %s: %s", mount, redactRecoveryPassword(err.Error()))
	}
	if !vol.FullyDecrypted || vol.ProtectionOn {
		return fmt.Sprintf("BitLocker is already on or in progress for %s, nothing changed", mount), nil
	}

	keyID, password, err := ops.Enable(ctx, mount, method, vol, params.TPMRequired)
	if err != nil {
		return "", fmt.Errorf("turn on BitLocker for %s: %s", mount, redactRecoveryPassword(err.Error()))
	}

	var uploadErr error
	for attempt := 1; attempt <= bitlockerUploadAttempts; attempt++ {
		if uploadErr = upload(ctx, mount, keyID, password); uploadErr == nil {
			break
		}
		if attempt < bitlockerUploadAttempts {
			select {
			case <-ctx.Done():
				attempt = bitlockerUploadAttempts
			case <-time.After(bitlockerUploadRetryWait):
			}
		}
	}
	if uploadErr != nil {
		// Use a fresh context so a cancelled command still gets cleaned up.
		cleanCtx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()
		if offErr := ops.Disable(cleanCtx, mount); offErr != nil {
			return "", fmt.Errorf("recovery key could not be stored on the server (%s) and BitLocker could not be turned off again: %s", redactRecoveryPassword(uploadErr.Error()), redactRecoveryPassword(offErr.Error()))
		}
		return "", fmt.Errorf("recovery key could not be stored on the server, so BitLocker was turned off again for %s: %s", mount, redactRecoveryPassword(uploadErr.Error()))
	}
	return fmt.Sprintf("BitLocker turned on for %s (%s). The recovery key is stored on the server.", mount, method), nil
}

// executeBitLockerEnable runs the signed bitlocker.enable command.
func executeBitLockerEnable(ctx context.Context, id *state.Identity, dataDir string, env signedcmd.Envelope, client commandClient) (string, error) {
	var params BitLockerEnableParams
	if err := json.Unmarshal(env.Params, &params); err != nil {
		return "", fmt.Errorf("invalid bitlocker.enable params: %w", err)
	}
	var upload bitlockerKeyUploader
	if client != nil {
		upload = client.UploadBitLockerKey
	}
	return runBitLockerEnable(ctx, newBitLockerOps(), upload, params)
}

// BitLockerDisableParams matches the signed command params for bitlocker.disable.
type BitLockerDisableParams struct {
	Mount string `json:"mount"`
}

// runBitLockerDisable turns BitLocker off for one drive after validating the
// mount point against ^[A-Za-z]:$.
func runBitLockerDisable(ctx context.Context, ops bitlockerOps, params BitLockerDisableParams) (string, error) {
	if ops == nil {
		return "", errors.New("bitlocker.disable is not supported on this platform")
	}
	if !bitlockerMountPattern.MatchString(params.Mount) {
		return "", errors.New("bitlocker.disable requires a drive letter such as C colon")
	}
	mount := strings.ToUpper(params.Mount)
	vol, err := ops.Status(ctx, mount)
	if err != nil {
		return "", fmt.Errorf("read BitLocker status of %s: %s", mount, redactRecoveryPassword(err.Error()))
	}
	if vol.FullyDecrypted && !vol.ProtectionOn {
		return fmt.Sprintf("BitLocker is already off for %s, nothing changed", mount), nil
	}
	if err := ops.Disable(ctx, mount); err != nil {
		return "", fmt.Errorf("turn off BitLocker for %s: %s", mount, redactRecoveryPassword(err.Error()))
	}
	return fmt.Sprintf("BitLocker decryption started for %s.", mount), nil
}

// executeBitLockerDisable runs the signed bitlocker.disable command.
func executeBitLockerDisable(ctx context.Context, _ *state.Identity, _ string, env signedcmd.Envelope) (string, error) {
	var params BitLockerDisableParams
	if err := json.Unmarshal(env.Params, &params); err != nil {
		return "", fmt.Errorf("invalid bitlocker.disable params: %w", err)
	}
	return runBitLockerDisable(ctx, newBitLockerOps(), params)
}
