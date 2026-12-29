// SPDX-License-Identifier: AGPL-3.0-only
package guard

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestSafeUninstallMSIValidAndRefusesInjectedStrings(t *testing.T) {
	t.Parallel()

	var ranBin string
	var ranArgs []string
	u := &SafeUninstaller{
		MsiexecPath: `C:\Windows\System32\msiexec.exe`,
		RunCommand: func(_ context.Context, binary string, args []string) error {
			ranBin = binary
			ranArgs = append([]string(nil), args...)
			return nil
		},
	}

	// Valid MSI ProductCode GUID executes ONLY system msiexec /x {GUID} /qn /norestart.
	guid := "{12345678-1234-4ABC-8DEF-0123456789AB}"
	if err := u.Execute(context.Background(), UninstallRequest{
		Kind:        UninstallMSI,
		ProductCode: guid,
	}); err != nil {
		t.Fatalf("valid MSI uninstall failed: %v", err)
	}
	if ranBin != `C:\Windows\System32\msiexec.exe` || len(ranArgs) != 4 || ranArgs[0] != "/x" || ranArgs[1] != guid {
		t.Fatalf("unexpected MSI exec plan: bin=%q args=%v", ranBin, ranArgs)
	}

	// Planted registry UninstallString MUST always be refused!
	if err := u.Execute(context.Background(), UninstallRequest{
		Kind:              UninstallMSI,
		ProductCode:       guid,
		RawRegistryString: `cmd.exe /c powershell -enc AAAA`,
	}); !errors.Is(err, ErrUninstallRawStringBlocked) {
		t.Fatalf("expected ErrUninstallRawStringBlocked, got %v", err)
	}

	// Shell injection inside ProductCode MUST be refused!
	for _, bad := range []string{
		"{12345678-1234-4ABC-8DEF-0123456789AB} && calc.exe",
		"12345678-1234-4ABC-8DEF-0123456789AB",
		`/i https://evil.example/payload.msi`,
		"",
	} {
		if _, err := u.ValidateAndPlan(UninstallRequest{Kind: UninstallMSI, ProductCode: bad}); !errors.Is(err, ErrUninstallInvalidProduct) {
			t.Errorf("bad ProductCode %q: expected ErrUninstallInvalidProduct, got %v", bad, err)
		}
	}
}

func TestSafeUninstallStoreWingetStrictPackageID(t *testing.T) {
	t.Parallel()

	u := &SafeUninstaller{WingetPath: `C:\Users\Admin\AppData\Local\Microsoft\WindowsApps\winget.exe`}
	plan, err := u.ValidateAndPlan(UninstallRequest{
		Kind:      UninstallStoreOrWinget,
		PackageID: "Mozilla.Firefox",
	})
	if err != nil {
		t.Fatalf("valid winget uninstall failed: %v", err)
	}
	if plan.Args[0] != "uninstall" || plan.Args[2] != "Mozilla.Firefox" {
		t.Fatalf("unexpected winget args: %v", plan.Args)
	}

	for _, bad := range []string{
		"Mozilla.Firefox && calc.exe",
		"--all",
		"../evil",
		"pkg with space",
		"",
	} {
		if _, err := u.ValidateAndPlan(UninstallRequest{Kind: UninstallStoreOrWinget, PackageID: bad}); !errors.Is(err, ErrUninstallInvalidPackageID) {
			t.Errorf("bad PackageID %q: expected ErrUninstallInvalidPackageID, got %v", bad, err)
		}
	}
}

func TestSafeUninstallSignedProgramFilesBlocksPlantedUnsignedAndWrongPublisher(t *testing.T) {
	t.Parallel()

	pfDir := t.TempDir()
	outsideDir := t.TempDir()
	goodExe := filepath.Join(pfDir, "AcmeApp", "uninstall.exe")
	outsideExe := filepath.Join(outsideDir, "evil.exe")
	lolbinExe := filepath.Join(pfDir, "AcmeApp", "powershell.exe")

	if err := os.MkdirAll(filepath.Dir(goodExe), 0o700); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{goodExe, outsideExe, lolbinExe} {
		if err := os.WriteFile(p, []byte("MZ"), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	u := &SafeUninstaller{
		ProgramFilesDirs: []string{pfDir},
		VerifySignature: func(path string) (AuthenticodeInfo, error) {
			if path == goodExe {
				return AuthenticodeInfo{Valid: true, Publisher: "Acme Software Ltd"}, nil
			}
			return AuthenticodeInfo{Valid: false}, errors.New("unsigned")
		},
	}

	// 1. Valid signed Program Files uninstaller with matching publisher and allow-listed flag.
	plan, err := u.ValidateAndPlan(UninstallRequest{
		Kind:              UninstallSignedProgramFiles,
		ExecutablePath:    goodExe,
		ExpectedPublisher: "Acme Software Ltd",
		SilentFlag:        "/VERYSILENT",
	})
	if err != nil || plan.Binary != goodExe || len(plan.Args) != 1 || plan.Args[0] != "/VERYSILENT" {
		t.Fatalf("expected valid signed Program Files plan, got plan=%+v err=%v", plan, err)
	}

	// 2. Wrong publisher MUST be refused.
	if _, err := u.ValidateAndPlan(UninstallRequest{
		Kind:              UninstallSignedProgramFiles,
		ExecutablePath:    goodExe,
		ExpectedPublisher: "Other Vendor Inc",
		SilentFlag:        "/S",
	}); !errors.Is(err, ErrUninstallPublisherMismatch) {
		t.Fatalf("expected ErrUninstallPublisherMismatch, got %v", err)
	}

	// 3. Binary outside Program Files MUST be refused even if signed.
	if _, err := u.ValidateAndPlan(UninstallRequest{
		Kind:              UninstallSignedProgramFiles,
		ExecutablePath:    outsideExe,
		ExpectedPublisher: "Acme Software Ltd",
		SilentFlag:        "/S",
	}); !errors.Is(err, ErrUninstallUnsafePath) {
		t.Fatalf("expected ErrUninstallUnsafePath for outside binary, got %v", err)
	}

	// 4. LOLBin inside Program Files MUST be refused.
	if _, err := u.ValidateAndPlan(UninstallRequest{
		Kind:              UninstallSignedProgramFiles,
		ExecutablePath:    lolbinExe,
		ExpectedPublisher: "Microsoft Corporation",
		SilentFlag:        "/S",
	}); !errors.Is(err, ErrUninstallLOLBinBlocked) {
		t.Fatalf("expected ErrUninstallLOLBinBlocked, got %v", err)
	}

	// 5. Arbitrary / injected silent flag MUST be refused.
	if _, err := u.ValidateAndPlan(UninstallRequest{
		Kind:              UninstallSignedProgramFiles,
		ExecutablePath:    goodExe,
		ExpectedPublisher: "Acme Software Ltd",
		SilentFlag:        `/S && calc.exe`,
	}); !errors.Is(err, ErrUninstallInvalidFlag) {
		t.Fatalf("expected ErrUninstallInvalidFlag, got %v", err)
	}

	// 6. Unsigned binary inside Program Files MUST be refused.
	unsignedExe := filepath.Join(pfDir, "AcmeApp", "unsigned.exe")
	if err := os.WriteFile(unsignedExe, []byte("MZ"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := u.ValidateAndPlan(UninstallRequest{
		Kind:              UninstallSignedProgramFiles,
		ExecutablePath:    unsignedExe,
		ExpectedPublisher: "Acme Software Ltd",
	}); !errors.Is(err, ErrUninstallNotSigned) {
		t.Fatalf("expected ErrUninstallNotSigned, got %v", err)
	}
}

func TestWindowsLiveAuthenticodeVerification(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("Windows Authenticode verification test")
	}
	// Verify WinVerifyTrust rejects an unsigned fake binary.
	unsigned := filepath.Join(t.TempDir(), "unsigned.exe")
	if err := os.WriteFile(unsigned, []byte("not a signed PE"), 0o600); err != nil {
		t.Fatal(err)
	}
	if info, err := VerifyAuthenticodeSignature(unsigned); err == nil || info.Valid {
		t.Fatalf("expected unsigned file to fail WinVerifyTrust, got info=%+v err=%v", info, err)
	}
}
