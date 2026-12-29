// SPDX-License-Identifier: AGPL-3.0-only
// Command ruru-agent-updater verifies offline-signed agent updates, stages them
// under <install-dir>/.staging with a swap_state.json journal (B-047 R2.5),
// performs atomic .prev swaps, and rolls back automatically on health failure.
package main

import (
	"context"
	"flag"
	"fmt"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	agentenroll "github.com/ruru-security/ruru/internal/agent/enroll"
	"github.com/ruru-security/ruru/internal/agent/identity"
	"github.com/ruru-security/ruru/internal/agent/state"
	"github.com/ruru-security/ruru/internal/release"
	"github.com/ruru-security/ruru/internal/updater"
)

// Version identifies the ruru-agent-updater build version.
const Version = "0.1.0-dev"

func main() {
	if len(os.Args) > 1 && os.Args[1] == "version" {
		fmt.Printf("ruru-agent-updater %s\n", Version)
		return
	}

	fs := flag.NewFlagSet("ruru-agent-updater", flag.ExitOnError)
	installDir := fs.String("install-dir", defaultUpdaterInstallDir(), "Agent installation directory")
	dataDir := fs.String("data-dir", defaultUpdaterDataDir(), "Protected updater data directory")
	pollInterval := fs.Duration("poll", 30*time.Second, "Offer polling interval")
	_ = fs.Parse(os.Args[1:])

	if ranAsService, err := maybeRunWindowsService(*installDir, *dataDir, *pollInterval); ranAsService {
		if err != nil {
			fmt.Fprintf(os.Stderr, "ruru-agent-updater service error: %v\n", err)
			os.Exit(1)
		}
		return
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := runUpdaterLoop(ctx, *installDir, *dataDir, *pollInterval); err != nil {
		fmt.Fprintf(os.Stderr, "ruru-agent-updater exited: %v\n", err)
		os.Exit(1)
	}
}

func runUpdaterLoop(ctx context.Context, installDir, dataDir string, poll time.Duration) error {
	if poll < 5*time.Second {
		poll = 5 * time.Second
	}
	ctrl := defaultServiceController()
	bootRunner := &updater.Runner{
		InstallDir: installDir,
		DataDir:    dataDir,
		Keys:       release.DefaultPinnedKeys(),
		Controller: ctrl,
	}
	if res, err := bootRunner.RecoverOnStartup(ctx); err != nil {
		fmt.Fprintf(os.Stderr, "ruru-agent-updater: startup recovery error: %v\n", err)
	} else if res != nil {
		fmt.Printf("ruru-agent-updater: startup recovery completed (rolled_back=%v)\n", res.RolledBack)
	}
	_ = updater.WriteUpdaterHeartbeat(dataDir, Version, time.Now().UTC())

	ticker := time.NewTicker(poll)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
			_ = updater.WriteUpdaterHeartbeat(dataDir, Version, time.Now().UTC())
			runner := buildLiveRunner(installDir, dataDir, ctrl)
			if runner == nil {
				continue
			}
			if res, err := runner.RunOnce(ctx); err != nil {
				fmt.Fprintf(os.Stderr, "ruru-agent-updater: cycle error: %v\n", err)
			} else if res != nil {
				fmt.Printf("ruru-agent-updater: update cycle finished (rolled_back=%v reason=%q)\n", res.RolledBack, res.RollbackReason)
			}
		}
	}
}

func buildLiveRunner(installDir, dataDir string, ctrl updater.ServiceController) *updater.Runner {
	id, err := state.Load(dataDir, time.Now().UTC())
	if err != nil || id == nil || len(id.Servers) == 0 {
		return nil
	}
	devKey, err := identity.OpenOrCreate(identity.NewDefaultOptions(dataDir))
	if err != nil {
		return nil
	}
	rawURL := strings.TrimSpace(id.Servers[0])
	if !strings.Contains(rawURL, "://") {
		rawURL = "https://" + rawURL
	}
	u, err := url.Parse(rawURL)
	if err != nil || u.Hostname() == "" {
		return nil
	}
	tlsConf, err := state.SessionTLSConfig(id, devKey, u.Hostname(), time.Now)
	if err != nil {
		return nil
	}
	return &updater.Runner{
		InstallDir:    installDir,
		DataDir:       dataDir,
		ServerBaseURL: strings.TrimRight(rawURL, "/"),
		Keys:          release.DefaultPinnedKeys(),
		HTTPClient:    state.DefaultHTTPClient(agentenroll.Server{Host: u.Hostname()}, tlsConf),
		Controller:    ctrl,
	}
}
