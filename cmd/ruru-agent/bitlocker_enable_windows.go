// SPDX-License-Identifier: AGPL-3.0-only
//go:build windows

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
)

type windowsBitLockerOps struct{}

func newBitLockerOps() bitlockerOps { return windowsBitLockerOps{} }

var bitlockerMethodNames = map[string]string{
	"XTS_AES_256": "XtsAes256",
	"XTS_AES_128": "XtsAes128",
	"AES_256":     "Aes256",
	"AES_128":     "Aes128",
}

var bitlockerKeyIDPattern = regexp.MustCompile(`^\{?[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\}?$`)

// Status reads the volume state. The mount is validated by the caller as a drive letter.
func (windowsBitLockerOps) Status(ctx context.Context, mount string) (bitlockerVolume, error) {
	script := fmt.Sprintf(`$v = Get-BitLockerVolume -MountPoint '%s' -ErrorAction Stop; [pscustomobject]@{volume_status=[string]$v.VolumeStatus; protection=[string]$v.ProtectionStatus; volume_type=[string]$v.VolumeType} | ConvertTo-Json -Compress`, mount)
	out, err := runPowerShellCommand(ctx, script)
	if err != nil {
		return bitlockerVolume{}, fmt.Errorf("%w: %s", err, strings.TrimSpace(out))
	}
	var parsed struct {
		VolumeStatus string `json:"volume_status"`
		Protection   string `json:"protection"`
		VolumeType   string `json:"volume_type"`
	}
	if err := json.Unmarshal([]byte(strings.TrimSpace(out)), &parsed); err != nil {
		return bitlockerVolume{}, errors.New("could not read the BitLocker status")
	}
	return bitlockerVolume{
		FullyDecrypted: strings.EqualFold(parsed.VolumeStatus, "FullyDecrypted"),
		ProtectionOn:   strings.EqualFold(parsed.Protection, "On"),
		IsOSVolume:     strings.EqualFold(parsed.VolumeType, "OperatingSystem"),
	}, nil
}

// Enable starts encryption of used space with a recovery password protector, and
// a TPM protector on the system drive, then returns the recovery password.
func (windowsBitLockerOps) Enable(ctx context.Context, mount, method string, vol bitlockerVolume, tpmRequired bool) (string, string, error) {
	psMethod, ok := bitlockerMethodNames[method]
	if !ok {
		return "", "", fmt.Errorf("encryption method %s is not supported on this agent", method)
	}
	args := fmt.Sprintf(`-MountPoint '%s' -EncryptionMethod %s -UsedSpaceOnly -RecoveryPasswordProtector`, mount, psMethod)
	if vol.IsOSVolume {
		tpm, err := runPowerShellCommand(ctx, `$t = Get-Tpm; if ($t.TpmPresent -and $t.TpmReady) { 'ready' } else { 'missing' }`)
		if err != nil || !strings.Contains(tpm, "ready") {
			return "", "", errors.New("this computer has no ready TPM, so the system drive cannot be protected automatically")
		}
		args += ` -TpmProtector -SkipHardwareTest`
	} else if tpmRequired {
		return "", "", errors.New("tpm_required is only valid for the system drive")
	}
	script := fmt.Sprintf(`$r = Enable-BitLocker %s -ErrorAction Stop; $p = $r.KeyProtector | Where-Object { $_.KeyProtectorType -eq 'RecoveryPassword' } | Select-Object -Last 1; [pscustomobject]@{id=[string]$p.KeyProtectorId; password=[string]$p.RecoveryPassword} | ConvertTo-Json -Compress`, args)
	out, err := runPowerShellCommand(ctx, script)
	if err != nil {
		return "", "", fmt.Errorf("%w: %s", err, strings.TrimSpace(out))
	}
	var parsed struct {
		ID       string `json:"id"`
		Password string `json:"password"`
	}
	if err := json.Unmarshal([]byte(strings.TrimSpace(out)), &parsed); err != nil || parsed.ID == "" || parsed.Password == "" {
		// Encryption may already have started, so undo it rather than leave a key nobody has.
		_ = windowsBitLockerOps{}.Disable(ctx, mount)
		return "", "", errors.New("BitLocker started but the recovery key could not be read, so it was turned off again")
	}
	if !bitlockerKeyIDPattern.MatchString(parsed.ID) {
		_ = windowsBitLockerOps{}.Disable(ctx, mount)
		return "", "", errors.New("BitLocker returned an unexpected key id, so it was turned off again")
	}
	return parsed.ID, parsed.Password, nil
}

// Disable turns BitLocker off for the volume.
func (windowsBitLockerOps) Disable(ctx context.Context, mount string) error {
	out, err := runPowerShellCommand(ctx, fmt.Sprintf(`Disable-BitLocker -MountPoint '%s' -ErrorAction Stop | Out-Null`, mount))
	if err != nil {
		return fmt.Errorf("%w: %s", err, strings.TrimSpace(out))
	}
	return nil
}
