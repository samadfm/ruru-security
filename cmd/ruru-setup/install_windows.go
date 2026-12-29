//go:build windows

// SPDX-License-Identifier: AGPL-3.0-only
package main

import (
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

const (
	defaultInstallDir  = `C:\Program Files\Ruru\Agent`
	defaultDataDir     = `C:\ProgramData\Ruru\Agent`
	agentServiceName   = "RuruAgent"
	agentServiceDesc   = "Ruru Endpoint Security Agent (read-only posture, Defender telemetry, and Server sync)"
	updaterServiceName = "RuruAgentUpdater"
	updaterServiceDesc = "Ruru Endpoint Security Agent Automatic Updater (offline-signed release verifier)"
)

// expectedAuthenticodePublisher is injected at release build time once a code
// signing certificate is configured. Empty allows unsigned LAN test builds.
var expectedAuthenticodePublisher = ""

// installWindowsAgent ports packaging/windows/install-agent.ps1 to pure Go
// (golang.org/x/sys/windows/svc/mgr + registry API + Win32 DACLs, zero PowerShell).
func installWindowsAgent(dl *DownloadedInstall, installDir, dataDir string) error {
	if err := os.MkdirAll(installDir, 0o750); err != nil {
		return fmt.Errorf("create install dir: %w", err)
	}
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return fmt.Errorf("create data dir: %w", err)
	}
	if err := applySystemAdminsOnlyACL(dataDir, true); err != nil {
		return fmt.Errorf("lock data dir ACL: %w", err)
	}

	// Stop existing services before replacing binaries.
	_ = stopServiceIfRunning(updaterServiceName, 30*time.Second)
	_ = stopServiceIfRunning(agentServiceName, 30*time.Second)

	agentDst := filepath.Join(installDir, "ruru-agent.exe")
	if err := copyFileAtomic(dl.AgentPath, agentDst); err != nil {
		return fmt.Errorf("install ruru-agent.exe: %w", err)
	}

	trayDst := ""
	if dl.TrayPath != "" {
		trayDst = filepath.Join(installDir, "ruru-tray.exe")
		if err := copyFileAtomic(dl.TrayPath, trayDst); err != nil {
			return fmt.Errorf("install ruru-tray.exe: %w", err)
		}
	}

	updaterDst := ""
	if dl.UpdaterPath != "" {
		updaterDst = filepath.Join(installDir, "ruru-agent-updater.exe")
		if err := copyFileAtomic(dl.UpdaterPath, updaterDst); err != nil {
			return fmt.Errorf("install ruru-agent-updater.exe: %w", err)
		}
	}

	bundlePath := filepath.Join(dataDir, "enrollment-bundle.json")
	if err := os.WriteFile(bundlePath, dl.BundleJSON, 0o600); err != nil {
		return fmt.Errorf("write enrollment-bundle.json: %w", err)
	}
	if err := applySystemAdminsOnlyACL(bundlePath, false); err != nil {
		return fmt.Errorf("lock enrollment-bundle.json ACL: %w", err)
	}

	if err := installOrUpdateAgentService(agentDst, dataDir); err != nil {
		return fmt.Errorf("install RuruAgent service: %w", err)
	}
	if updaterDst != "" {
		if err := installOrUpdateUpdaterService(updaterDst, installDir, dataDir); err != nil {
			return fmt.Errorf("install RuruAgentUpdater service: %w", err)
		}
	}

	if trayDst != "" {
		icoPath := filepath.Join(installDir, "ruru-owl.ico")
		// #nosec G204 -- trayDst is the SHA-256 verified binary we just installed under installDir.
		if err := exec.Command(trayDst, "--write-ico", icoPath).Run(); err != nil {
			icoPath = trayDst
		}
		if err := registerExplorerScanMenu(registry.LOCAL_MACHINE, `SOFTWARE\Classes`, trayDst, icoPath); err != nil {
			return fmt.Errorf("register Explorer scan menu: %w", err)
		}
		if err := registerTrayLogonAutorun(registry.LOCAL_MACHINE, trayDst); err != nil {
			return fmt.Errorf("register tray logon autorun: %w", err)
		}
	}

	return nil
}

// applySystemAdminsOnlyACL sets a protected DACL granting Full Control strictly
// to SYSTEM (SY) and BUILTIN\Administrators (BA), matching install-agent.ps1.
func applySystemAdminsOnlyACL(path string, isDir bool) error {
	sddl := "D:P(A;;FA;;;SY)(A;;FA;;;BA)"
	if isDir {
		sddl = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"
	}
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return err
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	return windows.SetNamedSecurityInfo(
		path,
		windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
		nil,
		nil,
		dacl,
		nil,
	)
}

func stopServiceIfRunning(name string, timeout time.Duration) error {
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer func() { _ = m.Disconnect() }()
	s, err := m.OpenService(name)
	if err != nil {
		return nil
	}
	defer func() { _ = s.Close() }()
	st, err := s.Query()
	if err != nil || st.State == svc.Stopped {
		return nil
	}
	_, _ = s.Control(svc.Stop)
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		st, err := s.Query()
		if err != nil || st.State == svc.Stopped {
			return nil
		}
		time.Sleep(500 * time.Millisecond)
	}
	return fmt.Errorf("service %s did not stop within %s", name, timeout)
}

func installOrUpdateAgentService(agentExe, dataDir string) error {
	m, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("connect SCM (run as Administrator): %w", err)
	}
	defer func() { _ = m.Disconnect() }()

	cfg := mgr.Config{
		ServiceType:      windows.SERVICE_WIN32_OWN_PROCESS,
		StartType:        mgr.StartAutomatic,
		ErrorControl:     mgr.ErrorNormal,
		BinaryPathName:   fmt.Sprintf(`"%s" run --data-dir "%s"`, agentExe, dataDir),
		DisplayName:      "Ruru Endpoint Security Agent",
		Description:      agentServiceDesc,
		ServiceStartName: "LocalSystem",
	}

	s, err := m.OpenService(agentServiceName)
	if err == nil {
		if uerr := s.UpdateConfig(cfg); uerr != nil {
			_ = s.Close()
			return uerr
		}
	} else {
		s, err = m.CreateService(agentServiceName, agentExe, cfg, "run", "--data-dir", dataDir)
		if err != nil {
			return err
		}
	}
	defer func() { _ = s.Close() }()

	_ = s.SetRecoveryActions([]mgr.RecoveryAction{
		{Type: mgr.ServiceRestart, Delay: 5 * time.Second},
		{Type: mgr.ServiceRestart, Delay: 15 * time.Second},
		{Type: mgr.ServiceRestart, Delay: 60 * time.Second},
	}, 86400)

	return s.Start()
}

// buildUpdaterServiceConfig constructs the Windows SYSTEM service configuration
// for RuruAgentUpdater (B-047 4d6).
func buildUpdaterServiceConfig(updaterExe, installDir, dataDir string) mgr.Config {
	return mgr.Config{
		ServiceType:      windows.SERVICE_WIN32_OWN_PROCESS,
		StartType:        mgr.StartAutomatic,
		ErrorControl:     mgr.ErrorNormal,
		BinaryPathName:   fmt.Sprintf(`"%s" --install-dir "%s" --data-dir "%s"`, updaterExe, installDir, dataDir),
		DisplayName:      "Ruru Endpoint Security Agent Updater",
		Description:      updaterServiceDesc,
		ServiceStartName: "LocalSystem",
	}
}

func installOrUpdateUpdaterService(updaterExe, installDir, dataDir string) error {
	m, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("connect SCM (run as Administrator): %w", err)
	}
	defer func() { _ = m.Disconnect() }()

	cfg := buildUpdaterServiceConfig(updaterExe, installDir, dataDir)
	s, err := m.OpenService(updaterServiceName)
	if err == nil {
		if uerr := s.UpdateConfig(cfg); uerr != nil {
			_ = s.Close()
			return uerr
		}
	} else {
		s, err = m.CreateService(updaterServiceName, updaterExe, cfg, "--install-dir", installDir, "--data-dir", dataDir)
		if err != nil {
			return err
		}
	}
	defer func() { _ = s.Close() }()

	_ = s.SetRecoveryActions([]mgr.RecoveryAction{
		{Type: mgr.ServiceRestart, Delay: 5 * time.Second},
		{Type: mgr.ServiceRestart, Delay: 15 * time.Second},
		{Type: mgr.ServiceRestart, Delay: 60 * time.Second},
	}, 86400)

	return s.Start()
}

// registerExplorerScanMenu writes the 4 Explorer right-click "Scan with Ruru"
// cascading submenus via the Windows registry API (matching install-agent.ps1
// and upgrade-local.ps1 verbatim, zero PowerShell / zero reg.exe).
func registerExplorerScanMenu(rootKey registry.Key, basePrefix, trayExe, icoPath string) error {
	targets := []struct {
		sub string
		arg string
	}{
		{`*\shell\RuruScan`, `%1`},
		{`Directory\shell\RuruScan`, `%1`},
		{`Directory\Background\shell\RuruScan`, `%V`},
		{`Drive\shell\RuruScan`, `%1`},
	}

	for _, tg := range targets {
		baseKeyPath := basePrefix + `\` + tg.sub
		_ = registry.DeleteKey(rootKey, baseKeyPath+`\command`)

		k, _, err := registry.CreateKey(rootKey, baseKeyPath, registry.SET_VALUE|registry.CREATE_SUB_KEY)
		if err != nil {
			return err
		}
		if err := k.SetStringValue("MUIVerb", "Scan with Ruru"); err != nil {
			_ = k.Close()
			return err
		}
		if err := k.SetStringValue("Icon", icoPath); err != nil {
			_ = k.Close()
			return err
		}
		if err := k.SetStringValue("SubCommands", ""); err != nil {
			_ = k.Close()
			return err
		}
		_ = k.Close()

		subs := []struct {
			name  string
			label string
			cmd   string
		}{
			{"01ScanItem", "Scan this item", fmt.Sprintf(`"%s" --scan-path "%s"`, trayExe, tg.arg)},
			{"02QuickScan", "Quick scan", fmt.Sprintf(`"%s" --quick-scan`, trayExe)},
			{"03FullScan", "Full scan", fmt.Sprintf(`"%s" --full-scan`, trayExe)},
		}
		for _, sub := range subs {
			skPath := baseKeyPath + `\shell\` + sub.name
			sk, _, err := registry.CreateKey(rootKey, skPath, registry.SET_VALUE|registry.CREATE_SUB_KEY)
			if err != nil {
				return err
			}
			_ = sk.SetStringValue("", sub.label)
			_ = sk.SetStringValue("Icon", icoPath)
			_ = sk.Close()

			ck, _, err := registry.CreateKey(rootKey, skPath+`\command`, registry.SET_VALUE)
			if err != nil {
				return err
			}
			err = ck.SetStringValue("", sub.cmd)
			_ = ck.Close()
			if err != nil {
				return err
			}
		}
	}
	return nil
}

// registerTrayLogonAutorun registers ruru-tray.exe to start in the user's
// interactive session at logon via HKLM\...\Run (least privilege, no PowerShell).
func registerTrayLogonAutorun(rootKey registry.Key, trayExe string) error {
	k, _, err := registry.CreateKey(rootKey, `SOFTWARE\Microsoft\Windows\CurrentVersion\Run`, registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer func() { _ = k.Close() }()
	return k.SetStringValue("RuruTray", fmt.Sprintf(`"%s"`, trayExe))
}

func copyFileAtomic(src, dst string) error {
	// #nosec G304 -- src and dst are controlled bootstrapper paths.
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer func() { _ = in.Close() }()
	tmp := dst + ".tmp"
	// #nosec G304 -- tmp is adjacent to the controlled install destination.
	out, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := out.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, dst)
}
