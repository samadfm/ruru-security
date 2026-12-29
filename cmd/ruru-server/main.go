// SPDX-License-Identifier: AGPL-3.0-only
// Command ruru-server runs the self hosted Ruru SMB security management server,
// serving the Svelte web console on a LAN-only port (9443) and the mTLS agent
// gateway on a dedicated port (8443) per ADR-030.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"os/user"
	"strings"
	"syscall"
	"time"

	"github.com/ruru-security/ruru/internal/approval"
	"github.com/ruru-security/ruru/internal/server/auth"
	"github.com/ruru-security/ruru/internal/serverdb"
)

// Version identifies the ruru-server build version.
const Version = "0.1.0-dev"

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintf(os.Stderr, "ruru-server: %v\n", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) > 0 {
		switch args[0] {
		case "version", "-v", "--version":
			fmt.Printf("ruru-server %s\n", Version)
			return nil
		case "install":
			if err := installService(); err != nil {
				return err
			}
			fmt.Printf("Installed Windows service %s\n", ServiceName)
			return nil
		case "uninstall":
			if err := uninstallService(); err != nil {
				return err
			}
			fmt.Printf("Uninstalled Windows service %s\n", ServiceName)
			return nil
		case "start":
			if err := startService(); err != nil {
				return err
			}
			fmt.Printf("Started Windows service %s\n", ServiceName)
			return nil
		case "stop":
			if err := stopService(); err != nil {
				return err
			}
			fmt.Printf("Stopped Windows service %s\n", ServiceName)
			return nil
		case "run":
			return runForeground()
		case "migrate":
			return runMigrateCLI(args[1:])
		case "auth":
			return runAuthCLI(args[1:])
		case "breach-filter":
			return runBreachFilterCLI(args[1:])
		default:
			return fmt.Errorf("unknown command %q (supported: run, migrate, auth, breach-filter, install, start, stop, uninstall, version)", args[0])
		}
	}

	if inSvc, err := isWindowsService(); err == nil && inSvc {
		cfg, err := LoadConfig(nil)
		if err != nil {
			return err
		}
		return runAsService(cfg)
	}
	return runForeground()
}

func runForeground() error {
	cfg, err := LoadConfig(nil)
	if err != nil {
		return err
	}
	rt, err := NewRuntime(cfg)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	fmt.Printf("ruru-server %s listening: agent=%s console=%s\n", Version, cfg.AgentAddr, cfg.ConsoleAddr)
	return rt.Start(ctx)
}

// runAuthCLI handles local server-host break-glass administration commands
// (e.g. `ruru-server auth reset-mfa --email owner@example.nz` D.5).
func runAuthCLI(args []string) error {
	if len(args) == 0 || args[0] != "reset-mfa" {
		return errors.New("usage: ruru-server auth reset-mfa --email <admin-email>")
	}
	fs := flag.NewFlagSet("reset-mfa", flag.ContinueOnError)
	email := fs.String("email", "", "Administrator email to reset MFA for")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	targetEmail := strings.TrimSpace(*email)
	if targetEmail == "" {
		return errors.New("--email is required")
	}
	cfg, err := LoadConfig(nil)
	if err != nil {
		return err
	}
	if cfg.DatabaseURL == "" {
		return errors.New("RURU_DATABASE_DSN is not configured in server.env or environment")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	db, err := serverdb.Open(ctx, cfg.DatabaseURL)
	if err != nil {
		return fmt.Errorf("connect PostgreSQL: %w", err)
	}
	defer db.Close()

	osUser := "unknown"
	if u, err := user.Current(); err == nil && u.Username != "" {
		osUser = u.Username
	}
	svc, err := auth.NewService(auth.Config{
		RP:    approval.RelyingParty{ID: "localhost", Origin: "https://localhost:9443"},
		Store: auth.NewPgStore(db),
	})
	if err != nil {
		return err
	}
	if err := svc.ResetMFACLI(ctx, targetEmail, osUser); err != nil {
		return fmt.Errorf("reset MFA for %s: %w", targetEmail, err)
	}
	fmt.Printf("MFA reset complete for %s (actor OS user: %s). All existing sessions have been invalidated.\n", targetEmail, osUser)
	return nil
}

// runBreachFilterCLI handles the breach-filter build command for creating
// offline pwned password filter files from the HIBP SHA-1 list.
func runBreachFilterCLI(args []string) error {
	if len(args) == 0 || args[0] != "build" {
		return errors.New("usage: ruru-server breach-filter build --input <sha1-list.txt> --output <filter.bin> [--fpr 0.000001]")
	}
	fs := flag.NewFlagSet("build", flag.ContinueOnError)
	inputPath := fs.String("input", "", "Path to HIBP SHA-1 list (one per line, hex)")
	outputPath := fs.String("output", "", "Output filter file path")
	fpr := fs.Float64("fpr", 0.000001, "Target false positive rate (default 1 in 1,000,000)")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	if strings.TrimSpace(*inputPath) == "" || strings.TrimSpace(*outputPath) == "" {
		return errors.New("--input and --output are required")
	}

	fmt.Printf("Building offline pwned password filter...\n")
	fmt.Printf("Input: %s\n", *inputPath)
	fmt.Printf("Output: %s\n", *outputPath)
	fmt.Printf("Target false positive rate: %g\n", *fpr)

	k, m, err := auth.BuildOfflineFilter(*inputPath, *outputPath, *fpr)
	if err != nil {
		return fmt.Errorf("build filter: %w", err)
	}

	fmt.Printf("Filter built successfully.\n")
	fmt.Printf("Hash functions (k): %d\n", k)
	fmt.Printf("Filter size (m bits): %d\n", m)
	fmt.Printf("Filter size (bytes): %d\n", (m+7)/8)
	fmt.Printf("CC BY 4.0 attribution: https://haveibeenpwned.com/API/v3#PwnedPasswords\n")
	return nil
}
