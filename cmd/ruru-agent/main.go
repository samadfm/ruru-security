// SPDX-License-Identifier: AGPL-3.0-only

// Command ruru-agent runs the lightweight Ruru endpoint security agent service.
// In Phase 1 (T-043) it runs as a Windows service with strict memory limits
// (GOMEMLIMIT + Windows Job Object), evaluates local posture checks and
// Microsoft Defender status every 15 minutes, and writes JSON snapshots to
// %ProgramData%\Ruru\logs with a SYSTEM and Administrators only ACL.
package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/ruru-security/ruru/internal/guard"
)

// Version identifies the ruru-agent build version.
const Version = "0.1.0-dev"

func main() {
	os.Exit(runCLI(os.Args[1:], os.Stdout, os.Stderr))
}

func runCLI(args []string, stdout, stderr io.Writer) int {
	// Platform-specific initialization (DLL search order restriction on Windows).
	if err := platformInit(); err != nil {
		_, _ = fmt.Fprintf(stderr, "ruru-agent: platform init failed: %v\n", err)
		return 1
	}

	// Set the Go soft memory target before processing startup arguments.
	applyGoMemoryLimit(agentMemoryLimitBytes(os.Getenv("RURU_AGENT_MEMLIMIT_MB")))
	applyGoGCPercent(DefaultGoGCPercent)
	applyGoMaxProcs(DefaultMaxProcs)

	if len(args) == 0 {
		inSvc, err := isWindowsService()
		if err != nil {
			_, _ = fmt.Fprintf(stderr, "ruru-agent: detect service session: %v\n", err)
			return 1
		}
		if inSvc {
			cleanupJob, jobErr := applyOSResourceLimits(DefaultJobMemoryCapBytes)
			if jobErr != nil {
				_, _ = fmt.Fprintf(stderr, "ruru-agent: apply Job Object memory cap: %v\n", jobErr)
				return 1
			}
			defer cleanupJob()

			if err := runAsService(); err != nil {
				_, _ = fmt.Fprintf(stderr, "ruru-agent: service error: %v\n", err)
				return 1
			}
			return 0
		}
		printUsage(stdout)
		return 0
	}

	switch args[0] {
	case "version":
		_, _ = fmt.Fprintf(stdout, "ruru-agent %s\n", Version)
		return 0
	case "install":
		if err := installService(); err != nil {
			_, _ = fmt.Fprintf(stderr, "ruru-agent install failed: %v\n", err)
			return 1
		}
		_, _ = fmt.Fprintf(stdout, "Installed Windows service %s (log dir: %s)\n", ServiceName, defaultLogDir())
		return 0
	case "start":
		if err := startService(); err != nil {
			_, _ = fmt.Fprintf(stderr, "ruru-agent start failed: %v\n", err)
			return 1
		}
		_, _ = fmt.Fprintf(stdout, "Started Windows service %s\n", ServiceName)
		return 0
	case "stop":
		if err := stopService(); err != nil {
			_, _ = fmt.Fprintf(stderr, "ruru-agent stop failed: %v\n", err)
			return 1
		}
		_, _ = fmt.Fprintf(stdout, "Stopped Windows service %s\n", ServiceName)
		return 0
	case "uninstall":
		if err := uninstallService(); err != nil {
			_, _ = fmt.Fprintf(stderr, "ruru-agent uninstall failed: %v\n", err)
			return 1
		}
		_, _ = fmt.Fprintf(stdout, "Uninstalled Windows service %s\n", ServiceName)
		return 0
	case "once":
		return runOnceCommand(args[1:], stdout, stderr)
	case "run":
		return runSyncCommand(args[1:], stdout, stderr)
	case "diag":
		return runDiagCommand(args[1:], stdout, stderr)
	default:
		_, _ = fmt.Fprintf(stderr, "Unknown subcommand %q\n\n", args[0])
		printUsage(stderr)
		return 2
	}
}

func runOnceCommand(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("once", flag.ContinueOnError)
	fs.SetOutput(stderr)
	logDir := fs.String("log-dir", "", "optional directory to append the JSON status log (empty writes to stdout only)")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	cleanupJob, jobErr := applyOSResourceLimits(DefaultJobMemoryCapBytes)
	if jobErr != nil {
		_, _ = fmt.Fprintf(stderr, "ruru-agent: apply Job Object memory cap: %v\n", jobErr)
		return 1
	}
	defer cleanupJob()

	collector, err := NewDefaultCollector(*logDir)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "ruru-agent: init collector: %v\n", err)
		return 1
	}
	defer collector.Close()
	if *logDir == "" {
		collector.LogDir = ""
	}

	if _, err := collector.RunOnce(context.Background(), stdout); err != nil {
		_, _ = fmt.Fprintf(stderr, "ruru-agent once failed: %v\n", err)
		return 1
	}
	return 0
}

func printUsage(w io.Writer) {
	_, _ = fmt.Fprintf(w, "ruru-agent %s\n\n", Version)
	_, _ = fmt.Fprintln(w, "Usage:")
	_, _ = fmt.Fprintln(w, "  ruru-agent install                  Install the RuruAgent Windows service (elevated)")
	_, _ = fmt.Fprintln(w, "  ruru-agent start                    Start the RuruAgent Windows service (elevated)")
	_, _ = fmt.Fprintln(w, "  ruru-agent stop                     Stop the RuruAgent Windows service (elevated)")
	_, _ = fmt.Fprintln(w, "  ruru-agent uninstall                Stop and remove the RuruAgent Windows service (elevated)")
	_, _ = fmt.Fprintln(w, "  ruru-agent once [--log-dir PATH]    Run 1 posture + Defender snapshot in foreground")
	_, _ = fmt.Fprintln(w, "  ruru-agent run [--data-dir PATH]    Enroll (if needed) and run live Server report/policy loop")
	_, _ = fmt.Fprintln(w, "  ruru-agent diag [--output PATH]     Write diagnostic bundle zip to file")
	_, _ = fmt.Fprintln(w, "  ruru-agent version                  Print build version")
}

func runSyncCommand(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dataDir := fs.String("data-dir", defaultAgentDataDir(), "agent data directory holding enrollment-bundle.json and agent-identity.json")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	// Add agent data directory to allowed roots for path validation.
	guard.AddAllowedRoot(*dataDir)
	guard.AddAllowedRoot(filepath.Join(*dataDir, "quarantine"))

	cleanupJob, jobErr := applyOSResourceLimits(DefaultJobMemoryCapBytes)
	if jobErr != nil {
		_, _ = fmt.Fprintf(stderr, "ruru-agent: apply Job Object memory cap: %v\n", jobErr)
		return 1
	}
	defer cleanupJob()

	ctx := context.Background()
	runner, err := BootstrapAndStartSync(ctx, SyncConfig{
		DataDir: *dataDir,
		OnError: func(err error) {
			_, _ = fmt.Fprintf(stderr, "ruru-agent sync error: %v\n", err)
		},
	})
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "ruru-agent run failed: %v\n", err)
		return 1
	}
	defer runner.Close()
	_, _ = fmt.Fprintf(stdout, "ruru-agent enrolled as device %s (tenant %s); starting report loop.\n",
		runner.Identity().DeviceID, runner.Identity().TenantID)
	if err := runner.Run(ctx); err != nil {
		_, _ = fmt.Fprintf(stderr, "ruru-agent sync stopped: %v\n", err)
		return 1
	}
	return 0
}

func runDiagCommand(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("diag", flag.ContinueOnError)
	fs.SetOutput(stderr)
	output := fs.String("output", "", "output zip file path (default: ruru-diag-<timestamp>.zip)")
	dataDir := fs.String("data-dir", defaultAgentDataDir(), "agent data directory holding enrollment-bundle.json and agent-identity.json")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	// Add agent data directory to allowed roots for path validation.
	guard.AddAllowedRoot(*dataDir)
	guard.AddAllowedRoot(filepath.Join(*dataDir, "quarantine"))

	cleanupJob, jobErr := applyOSResourceLimits(DefaultJobMemoryCapBytes)
	if jobErr != nil {
		_, _ = fmt.Fprintf(stderr, "ruru-agent: apply Job Object memory cap: %v\n", jobErr)
		return 1
	}
	defer cleanupJob()

	diag, err := collectDiagnostics(*dataDir)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "ruru-agent diag: collect diagnostics: %v\n", err)
		return 1
	}

	outPath := *output
	if outPath == "" {
		ts := time.Now().UTC().Format("20060102-150405")
		outPath = fmt.Sprintf("ruru-diag-%s.zip", ts)
	}

	if err := writeDiagZip(outPath, diag); err != nil {
		_, _ = fmt.Fprintf(stderr, "ruru-agent diag: write zip: %v\n", err)
		return 1
	}

	_, _ = fmt.Fprintf(stdout, "Diagnostic bundle written to %s\n", outPath)
	return 0
}
