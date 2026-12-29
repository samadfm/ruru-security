//go:build windows

// SPDX-License-Identifier: AGPL-3.0-only
package guard

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"

	"golang.org/x/sys/windows"
)

// UninstallKind identifies the strictly vetted software removal path (ADR-034 #6, T-091).
type UninstallKind string

const (
	// UninstallMSI removes an MSI package via system msiexec.exe /x {ProductCode} only.
	UninstallMSI UninstallKind = "msi"
	// UninstallStoreOrWinget removes a Microsoft Store or winget app by strict PackageID.
	UninstallStoreOrWinget UninstallKind = "store_winget"
	// UninstallSignedProgramFiles runs a standalone uninstaller ONLY when its
	// resolved path is inside Program Files and its Authenticode signature is
	// valid and issued to ExpectedPublisher.
	UninstallSignedProgramFiles UninstallKind = "signed_program_files"
)

// Sentinel errors returned by SafeUninstaller.
var (
	ErrUninstallInvalidKind       = errors.New("guard: unsupported uninstall kind")
	ErrUninstallInvalidProduct    = errors.New("guard: invalid MSI product code GUID")
	ErrUninstallInvalidPackageID  = errors.New("guard: invalid Store/winget package ID")
	ErrUninstallUnsafePath        = errors.New("guard: uninstaller path is outside Program Files or unsafe")
	ErrUninstallLOLBinBlocked     = errors.New("guard: system interpreter/LOLBin cannot be used as uninstaller")
	ErrUninstallInvalidFlag       = errors.New("guard: silent flag not in strict allow-list")
	ErrUninstallNotSigned         = errors.New("guard: uninstaller failed Authenticode signature check")
	ErrUninstallPublisherMismatch = errors.New("guard: uninstaller Authenticode publisher does not match expected publisher")
	ErrUninstallRawStringBlocked  = errors.New("guard: raw registry UninstallString execution is forbidden (ADR-034 #6)")
)

var (
	msiProductCodeRe = regexp.MustCompile(`^\{[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\}$`)
	packageIDRe      = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{1,127}$`)

	allowedSilentFlags = map[string]bool{
		"":            true,
		"/S":          true,
		"/SILENT":     true,
		"/VERYSILENT": true,
		"/quiet":      true,
		"--silent":    true,
		"/qn":         true,
		"/uninstall":  true,
	}

	blockedUninstallerNames = map[string]bool{
		"cmd.exe":        true,
		"powershell.exe": true,
		"pwsh.exe":       true,
		"wscript.exe":    true,
		"cscript.exe":    true,
		"mshta.exe":      true,
		"rundll32.exe":   true,
		"regsvr32.exe":   true,
		"msiexec.exe":    true,
		"certutil.exe":   true,
		"bitsadmin.exe":  true,
		"conhost.exe":    true,
		"forfiles.exe":   true,
		"pcalua.exe":     true,
		"sh":             true,
		"bash":           true,
	}
)

// UninstallRequest describes a vetted software removal action. Raw registry
// UninstallString values are never accepted or executed.
type UninstallRequest struct {
	Kind              UninstallKind `json:"kind"`
	ProductCode       string        `json:"product_code,omitempty"`       // MSI {GUID}
	PackageID         string        `json:"package_id,omitempty"`         // Store / winget package ID
	ExecutablePath    string        `json:"executable_path,omitempty"`    // Program Files .exe only
	ExpectedPublisher string        `json:"expected_publisher,omitempty"` // Authenticode publisher CN/O
	SilentFlag        string        `json:"silent_flag,omitempty"`        // Must be in allowedSilentFlags
	RawRegistryString string        `json:"raw_registry_string,omitempty"`
}

// PlannedExec is the exact binary + argument vector approved for direct exec
// (never passed through a shell).
type PlannedExec struct {
	Binary string
	Args   []string
}

// SignatureVerifier validates a binary's Authenticode signature and returns its publisher.
type SignatureVerifier func(path string) (AuthenticodeInfo, error)

// CommandRunner executes a vetted binary directly without any shell.
type CommandRunner func(ctx context.Context, binary string, args []string) error

// SafeUninstaller validates and executes safe software removals per ADR-034 #6.
type SafeUninstaller struct {
	ProgramFilesDirs []string
	MsiexecPath      string
	WingetPath       string
	VerifySignature  SignatureVerifier
	RunCommand       CommandRunner
	Timeout          time.Duration
}

// NewSafeUninstaller constructs a SafeUninstaller using OS defaults and real
// Win32 Authenticode verification on Windows.
func NewSafeUninstaller() *SafeUninstaller {
	pfDirs := defaultProgramFilesDirs()
	return &SafeUninstaller{
		ProgramFilesDirs: pfDirs,
		MsiexecPath:      defaultMsiexecPath(),
		WingetPath:       defaultWingetPath(),
		VerifySignature:  VerifyAuthenticodeSignature,
		RunCommand:       defaultExecRunner,
		Timeout:          5 * time.Minute,
	}
}

// ValidateAndPlan verifies req against every ADR-034 #6 rule without spawning
// any child process, returning the exact binary and argument vector to invoke.
func (u *SafeUninstaller) ValidateAndPlan(req UninstallRequest) (PlannedExec, error) {
	if strings.TrimSpace(req.RawRegistryString) != "" {
		return PlannedExec{}, ErrUninstallRawStringBlocked
	}
	switch req.Kind {
	case UninstallMSI:
		code := strings.TrimSpace(req.ProductCode)
		if !msiProductCodeRe.MatchString(code) {
			return PlannedExec{}, ErrUninstallInvalidProduct
		}
		bin := u.MsiexecPath
		if bin == "" {
			bin = defaultMsiexecPath()
		}
		return PlannedExec{
			Binary: bin,
			Args:   []string{"/x", code, "/qn", "/norestart"},
		}, nil

	case UninstallStoreOrWinget:
		pkg := strings.TrimSpace(req.PackageID)
		if !packageIDRe.MatchString(pkg) || strings.Contains(pkg, "..") {
			return PlannedExec{}, ErrUninstallInvalidPackageID
		}
		bin := u.WingetPath
		if bin == "" {
			bin = defaultWingetPath()
		}
		if strings.TrimSpace(bin) == "" {
			return PlannedExec{}, errors.New("guard: winget executable not available")
		}
		return PlannedExec{
			Binary: bin,
			Args:   []string{"uninstall", "--id", pkg, "--exact", "--silent", "--accept-source-agreements"},
		}, nil

	case UninstallSignedProgramFiles:
		return u.validateSignedProgramFiles(req)

	default:
		return PlannedExec{}, fmt.Errorf("%w: %q", ErrUninstallInvalidKind, req.Kind)
	}
}

// Execute validates req and runs the planned binary directly (never via a shell).
func (u *SafeUninstaller) Execute(ctx context.Context, req UninstallRequest) error {
	plan, err := u.ValidateAndPlan(req)
	if err != nil {
		return err
	}
	runner := u.RunCommand
	if runner == nil {
		runner = defaultExecRunner
	}
	timeout := u.Timeout
	if timeout <= 0 {
		timeout = 5 * time.Minute
	}
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	return runner(runCtx, plan.Binary, plan.Args)
}

func (u *SafeUninstaller) validateSignedProgramFiles(req UninstallRequest) (PlannedExec, error) {
	rawPath := strings.TrimSpace(req.ExecutablePath)
	if rawPath == "" || containsUnsafeShellChars(rawPath) {
		return PlannedExec{}, ErrUninstallUnsafePath
	}
	if strings.HasPrefix(rawPath, `\\`) || strings.HasPrefix(rawPath, `//`) {
		return PlannedExec{}, ErrUninstallUnsafePath
	}
	if !filepath.IsAbs(rawPath) {
		return PlannedExec{}, ErrUninstallUnsafePath
	}
	if !allowedSilentFlags[req.SilentFlag] {
		return PlannedExec{}, ErrUninstallInvalidFlag
	}

	cleaned := filepath.Clean(rawPath)
	if !strings.EqualFold(filepath.Ext(cleaned), ".exe") {
		return PlannedExec{}, ErrUninstallUnsafePath
	}
	if blockedUninstallerNames[strings.ToLower(filepath.Base(cleaned))] {
		return PlannedExec{}, ErrUninstallLOLBinBlocked
	}

	// Resolve symlinks/junctions so a link inside Program Files pointing out
	// to an attacker-controlled directory is always caught.
	resolved, err := filepath.EvalSymlinks(cleaned)
	if err != nil {
		return PlannedExec{}, fmt.Errorf("%w: %v", ErrUninstallUnsafePath, err)
	}
	info, err := os.Stat(resolved)
	if err != nil || info.IsDir() {
		return PlannedExec{}, ErrUninstallUnsafePath
	}
	if blockedUninstallerNames[strings.ToLower(filepath.Base(resolved))] {
		return PlannedExec{}, ErrUninstallLOLBinBlocked
	}

	dirs := u.ProgramFilesDirs
	if len(dirs) == 0 {
		dirs = defaultProgramFilesDirs()
	}
	if !isUnderAnyDirectory(resolved, dirs) {
		return PlannedExec{}, ErrUninstallUnsafePath
	}

	expectedPub := normalizePublisher(req.ExpectedPublisher)
	if expectedPub == "" {
		return PlannedExec{}, ErrUninstallPublisherMismatch
	}
	verifier := u.VerifySignature
	if verifier == nil {
		verifier = VerifyAuthenticodeSignature
	}
	sig, err := verifier(resolved)
	if err != nil || !sig.Valid {
		return PlannedExec{}, fmt.Errorf("%w: %v", ErrUninstallNotSigned, err)
	}
	if normalizePublisher(sig.Publisher) != expectedPub {
		return PlannedExec{}, fmt.Errorf("%w: got %q want %q", ErrUninstallPublisherMismatch, sig.Publisher, req.ExpectedPublisher)
	}

	var args []string
	if req.SilentFlag != "" {
		args = []string{req.SilentFlag}
	}
	return PlannedExec{Binary: resolved, Args: args}, nil
}

func defaultExecRunner(ctx context.Context, binary string, args []string) error {
	// #nosec G204 -- binary and args are strictly validated by ValidateAndPlan (never from raw registry strings or shell).
	cmd := exec.CommandContext(ctx, binary, args...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("guard: uninstall command failed: %w (output=%d bytes)", err, len(out))
	}
	return nil
}

func defaultProgramFilesDirs() []string {
	var dirs []string
	for _, env := range []string{"ProgramFiles", "ProgramFiles(x86)"} {
		if v := strings.TrimSpace(os.Getenv(env)); v != "" {
			dirs = append(dirs, filepath.Clean(v))
		}
	}
	if len(dirs) == 0 && runtime.GOOS == "windows" {
		dirs = []string{`C:\Program Files`, `C:\Program Files (x86)`}
	}
	return dirs
}

func defaultMsiexecPath() string {
	systemDir, err := windows.GetSystemDirectory()
	if err != nil || systemDir == "" {
		return filepath.Join(`C:\Windows`, "System32", "msiexec.exe")
	}
	return filepath.Join(systemDir, "msiexec.exe")
}

func defaultWingetPath() string {
	if runtime.GOOS != "windows" {
		return ""
	}
	// The App Installer package family name is constant.
	const packageFamily = "Microsoft.DesktopAppInstaller_8wekyb3d8bbwe"

	// Program Files\WindowsApps is the standard location for MSIX packages.
	programFiles := os.Getenv("ProgramFiles")
	if programFiles == "" {
		programFiles = `C:\Program Files`
	}
	appsDir := filepath.Join(programFiles, "WindowsApps")

	// Open the WindowsApps directory and look for the package family directory.
	entries, err := os.ReadDir(appsDir)
	if err != nil {
		return ""
	}

	var packageDir string
	for _, entry := range entries {
		if entry.IsDir() && strings.HasPrefix(entry.Name(), packageFamily) {
			packageDir = filepath.Join(appsDir, entry.Name())
			break
		}
	}
	if packageDir == "" {
		return ""
	}

	// winget.exe is typically in the package root or in a subdirectory.
	// Search for winget.exe in the package directory.
	// Clean and validate packageDir stays under appsDir to prevent path traversal.
	cleanPackageDir := filepath.Clean(packageDir)
	cleanAppsDir := filepath.Clean(appsDir)
	if !strings.HasPrefix(cleanPackageDir, cleanAppsDir+string(filepath.Separator)) && cleanPackageDir != cleanAppsDir {
		return ""
	}
	var wingetExePath string
	// #nosec G703 -- packageDir is validated to stay under appsDir before WalkDir.
	err = filepath.WalkDir(cleanPackageDir, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !d.IsDir() && strings.EqualFold(d.Name(), "winget.exe") {
			wingetExePath = path
			return filepath.SkipDir
		}
		return nil
	})
	if err != nil || wingetExePath == "" {
		return ""
	}

	// Verify the Authenticode signature is from Microsoft.
	info, err := VerifyAuthenticodeSignature(wingetExePath)
	if err != nil || !info.Valid {
		return ""
	}
	if !strings.Contains(info.Publisher, "Microsoft Corporation") {
		return ""
	}

	// Ensure the path is absolute and clean.
	wingetExePath, err = filepath.EvalSymlinks(wingetExePath)
	if err != nil || !filepath.IsAbs(wingetExePath) {
		return ""
	}

	return wingetExePath
}

func isUnderAnyDirectory(target string, allowedDirs []string) bool {
	normTarget := normalizePathForCompare(target)
	for _, dir := range allowedDirs {
		if strings.TrimSpace(dir) == "" {
			continue
		}
		resolvedDir := filepath.Clean(dir)
		if r, err := filepath.EvalSymlinks(resolvedDir); err == nil {
			resolvedDir = r
		}
		normDir := normalizePathForCompare(resolvedDir)
		if !strings.HasSuffix(normDir, string(filepath.Separator)) {
			normDir += string(filepath.Separator)
		}
		if strings.HasPrefix(normTarget, normDir) && len(normTarget) > len(normDir) {
			return true
		}
	}
	return false
}

func normalizePathForCompare(p string) string {
	c := filepath.Clean(p)
	if runtime.GOOS == "windows" {
		return strings.ToLower(c)
	}
	return c
}

func normalizePublisher(p string) string {
	return strings.ToLower(strings.Join(strings.Fields(strings.TrimSpace(p)), " "))
}

func containsUnsafeShellChars(s string) bool {
	return strings.ContainsAny(s, "&|;<>%`$\"'\r\n\x00")
}
