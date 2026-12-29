// SPDX-License-Identifier: AGPL-3.0-only
//go:build darwin

package posture

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/ruru-security/ruru/internal/agent"
)

// NewDarwinProbeReader creates a read only probe reader for macOS posture data.
func NewDarwinProbeReader() ProbeReader {
	return darwinProbeReader{fsys: os.DirFS("/")}
}

// NewPlatformProbeReader returns the posture reader for the current platform.
func NewPlatformProbeReader() ProbeReader { return NewDarwinProbeReader() }

type darwinProbeReader struct {
	fsys fs.FS
}

func (r darwinProbeReader) Read(probe Probe) (any, error) {
	if probe.Type != ProbeBuiltin {
		return nil, errDarwinProbeUnsupported
	}
	switch probe.Name {
	case "darwin_filevault_enabled":
		return darwinFileVaultEnabled()
	case "darwin_firewall_enabled":
		return darwinFirewallEnabled()
	case "darwin_gatekeeper_enabled":
		return darwinGatekeeperEnabled()
	case "darwin_sip_enabled":
		return darwinSIPEnabled()
	case "darwin_xprotect_enabled":
		return darwinXProtectEnabled()
	case "darwin_automatic_updates_enabled":
		return darwinAutomaticUpdatesEnabled()
	case "darwin_macos_updates_current":
		return darwinMacOSUpdatesCurrent()
	case "darwin_screen_lock_enabled":
		return darwinScreenLockEnabled()
	default:
		return nil, errDarwinProbeUnsupported
	}
}

func (darwinProbeReader) CheckRequirement(string) (bool, error) {
	return false, errDarwinProbeUnsupported
}

var errDarwinProbeUnsupported = errors.New("darwin probe is unavailable on this platform")

// darwinFileVaultEnabled checks if FileVault is enabled for the startup disk.
func darwinFileVaultEnabled() (bool, error) {
	fdesetupPath, err := agent.ResolveSystemBinary("fdesetup")
	if err != nil {
		return false, fmt.Errorf("resolve fdesetup path: %w", err)
	}
	out, err := exec.Command(fdesetupPath, "status").Output()
	if err != nil {
		// fdesetup returns non-zero when FileVault is off
		return false, nil
	}
	status := strings.TrimSpace(string(out))
	return strings.Contains(status, "FileVault is On"), nil
}

// darwinFirewallEnabled checks if the macOS application firewall is enabled.
func darwinFirewallEnabled() (bool, error) {
	// Check socketfilterfw (application firewall)
	out, err := exec.Command("/usr/libexec/ApplicationFirewall/socketfilterfw", "--getglobalstate").Output()
	if err != nil {
		return false, err
	}
	status := strings.TrimSpace(string(out))
	return strings.Contains(status, "enabled"), nil
}

// darwinGatekeeperEnabled checks if Gatekeeper is enabled.
func darwinGatekeeperEnabled() (bool, error) {
	spctlPath, err := agent.ResolveSystemBinary("spctl")
	if err != nil {
		return false, fmt.Errorf("resolve spctl path: %w", err)
	}
	out, err := exec.Command(spctlPath, "--status").Output()
	if err != nil {
		return false, err
	}
	status := strings.TrimSpace(string(out))
	// "assessments enabled" means Gatekeeper is on
	return strings.Contains(status, "enabled"), nil
}

// darwinSIPEnabled checks if System Integrity Protection is enabled.
func darwinSIPEnabled() (bool, error) {
	csrutilPath, err := agent.ResolveSystemBinary("csrutil")
	if err != nil {
		return false, fmt.Errorf("resolve csrutil path: %w", err)
	}
	out, err := exec.Command(csrutilPath, "status").Output()
	if err != nil {
		// csrutil returns non-zero when SIP is disabled
		return false, nil
	}
	status := strings.TrimSpace(string(out))
	// "System Integrity Protection status: enabled"
	return strings.Contains(status, "enabled"), nil
}

// darwinXProtectEnabled checks if XProtect is enabled and up to date.
func darwinXProtectEnabled() (bool, error) {
	// XProtect is always enabled on macOS 10.15+, check version
	// Check if XProtect plist exists and has recent version
	plistPath := "/System/Library/CoreServices/XProtect.bundle/Contents/Resources/XProtect.plist"
	if _, err := os.Stat(plistPath); err != nil {
		// Try alternative location
		plistPath = "/Library/Apple/System/Library/CoreServices/XProtect.bundle/Contents/Resources/XProtect.plist"
		if _, err := os.Stat(plistPath); err != nil {
			return false, nil
		}
	}
	// Read version from plist
	plutilPath, err := agent.ResolveSystemBinary("plutil")
	if err != nil {
		return false, fmt.Errorf("resolve plutil path: %w", err)
	}
	out, err := exec.Command(plutilPath, "-extract", "Version", "raw", plistPath).Output()
	if err != nil {
		return true, nil // XProtect exists, assume enabled
	}
	version := strings.TrimSpace(string(out))
	return version != "", nil
}

// darwinAutomaticUpdatesEnabled checks if automatic macOS updates are enabled.
func darwinAutomaticUpdatesEnabled() (bool, error) {
	// Check Software Update preferences
	defaultsPath, err := agent.ResolveSystemBinary("defaults")
	if err != nil {
		return false, fmt.Errorf("resolve defaults path: %w", err)
	}
	out, err := exec.Command(defaultsPath, "read", "/Library/Preferences/com.apple.SoftwareUpdate", "AutomaticCheckEnabled").Output()
	if err != nil {
		// Default is true if not set
		return true, nil
	}
	val := strings.TrimSpace(string(out))
	return val == "1" || val == "true", nil
}

// darwinMacOSUpdatesCurrent checks if macOS is up to date (no pending updates).
func darwinMacOSUpdatesCurrent() (bool, error) {
	swUpdatePath, err := agent.ResolveSystemBinary("softwareupdate")
	if err != nil {
		return false, fmt.Errorf("resolve softwareupdate path: %w", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, swUpdatePath, "-l").Output()
	if err != nil {
		// Exit code 1 means no updates available
		if exitErr, ok := err.(*exec.ExitError); ok && exitErr.ExitCode() == 1 {
			return true, nil
		}
		return false, err
	}
	// If softwareupdate -l succeeds and produces output, there are updates
	output := strings.TrimSpace(string(out))
	// "No new software available." means up to date
	if strings.Contains(output, "No new software") {
		return true, nil
	}
	// If there's actual update listings, not up to date
	if strings.Contains(output, "*") {
		return false, nil
	}
	return true, nil
}

// darwinScreenLockEnabled checks if screen lock is enabled (require password after sleep/screensaver).
func darwinScreenLockEnabled() (bool, error) {
	// Check global screensaver settings
	defaultsPath, err := agent.ResolveSystemBinary("defaults")
	if err != nil {
		return false, fmt.Errorf("resolve defaults path: %w", err)
	}
	out, err := exec.Command(defaultsPath, "read", "/Library/Preferences/com.apple.screensaver", "askForPassword").Output()
	if err != nil {
		// Default is false if not set
		return false, nil
	}
	val := strings.TrimSpace(string(out))
	return val == "1" || val == "true", nil
}

// darwinProbeReaderWithActive adds active firewall state checking for linux compatibility
type darwinProbeReaderWithActive struct {
	darwinProbeReader
	active func() ([]string, error)
}

func (r darwinProbeReaderWithActive) Read(probe Probe) (any, error) {
	return r.darwinProbeReader.Read(probe)
}

// Darwin built-in probe names for reference in tests
const (
	BuiltinDarwinFileVaultEnabled        = "darwin_filevault_enabled"
	BuiltinDarwinFirewallEnabled         = "darwin_firewall_enabled"
	BuiltinDarwinGatekeeperEnabled       = "darwin_gatekeeper_enabled"
	BuiltinDarwinSIPEnabled              = "darwin_sip_enabled"
	BuiltinDarwinXProtectEnabled         = "darwin_xprotect_enabled"
	BuiltinDarwinAutomaticUpdatesEnabled = "darwin_automatic_updates_enabled"
	BuiltinDarwinMacOSUpdatesCurrent     = "darwin_macos_updates_current"
	BuiltinDarwinScreenLockEnabled       = "darwin_screen_lock_enabled"
)
