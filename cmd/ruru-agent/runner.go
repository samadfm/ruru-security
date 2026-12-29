// SPDX-License-Identifier: AGPL-3.0-only
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/ruru-security/ruru/internal/agent/logrotate"
	"github.com/ruru-security/ruru/internal/posture"
	"github.com/ruru-security/ruru/internal/shield"
)

const (
	snapshotSchemaVersion = 1
	defenderQueryTimeout  = 30 * time.Second
)

// SnapshotRecord is a single JSON line written to the local agent status log.
type SnapshotRecord struct {
	SchemaVersion int             `json:"schema_version"`
	AgentVersion  string          `json:"agent_version"`
	CollectedAt   string          `json:"collected_at"`
	Hostname      string          `json:"hostname"`
	Posture       PostureSnapshot `json:"posture"`
	Defender      DefenderSnap    `json:"defender"`
}

// PostureSnapshot records the evaluated posture checks and aggregated score.
type PostureSnapshot struct {
	Score   posture.ScoreSummary `json:"score"`
	Results []posture.Result     `json:"results"`
}

// DefenderSnap records the read only Microsoft Defender status or error.
type DefenderSnap struct {
	Status             *shield.DefenderStatus `json:"status,omitempty"`
	Error              string                 `json:"error,omitempty"`
	ThirdPartyAVActive bool                   `json:"third_party_av_active,omitempty"`
}

// Collector runs periodic local posture and Defender status snapshots and
// appends them as JSON lines into a protected local log directory with size-based rotation.
type Collector struct {
	Checks         []posture.Check
	PostureReader  posture.ProbeReader
	DefenderReader shield.StatusReader
	LogDir         string
	LogRotator     *logrotate.Rotator
	Now            func() time.Time
	EnsureDir      func(dir string) error
	HostnameFn     func() (string, error)
	OnSnapshot     func(SnapshotRecord)
}

// NewDefaultCollector creates a Collector configured for live Windows execution.
func NewDefaultCollector(logDir string) (*Collector, error) {
	checks, err := posture.LoadEmbeddedChecks()
	if err != nil {
		return nil, fmt.Errorf("load embedded posture checks: %w", err)
	}
	if strings.TrimSpace(logDir) == "" {
		logDir = defaultLogDir()
	}
	logDir = filepath.Clean(logDir)
	rotator, err := logrotate.NewRotator(logDir, "agent-status", ".jsonl", logrotate.DefaultMaxFileSize, logrotate.DefaultMaxFiles)
	if err != nil {
		return nil, fmt.Errorf("init log rotator: %w", err)
	}
	return &Collector{
		Checks:         checks,
		PostureReader:  posture.NewPlatformProbeReader(),
		DefenderReader: shield.NewWMIStatusReader(),
		LogDir:         logDir,
		LogRotator:     rotator,
		Now:            time.Now,
		EnsureDir:      ensureSecureLogDir,
		HostnameFn:     os.Hostname,
	}, nil
}

// defaultLogDir resolves %ProgramData%\Ruru\logs on Windows (or a local
// fallback path on non Windows platforms).
func defaultLogDir() string {
	pd := strings.TrimSpace(os.Getenv("ProgramData"))
	if pd == "" {
		pd = `C:\ProgramData`
	}
	return filepath.Join(filepath.Clean(pd), "Ruru", "logs")
}

// Collect evaluates all loaded posture checks and reads Defender status once.
func (c *Collector) Collect(ctx context.Context) SnapshotRecord {
	nowFn := c.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	collectedAt := nowFn().UTC()

	host := ""
	if c.HostnameFn != nil {
		if h, err := c.HostnameFn(); err == nil {
			host = h
		}
	}

	checks := c.Checks
	if ctx.Err() != nil {
		checks = nil
	}
	results := posture.EvaluateChecks(checks, c.PostureReader)
	score := posture.CalculateScore(results)

	var defSnap DefenderSnap
	if ctx.Err() != nil {
		defSnap.Error = ctx.Err().Error()
	} else {
		// Reuse SecurityCenter2 rule (internal/posture/probes.go): defenderActive is false
		// only when a third-party antivirus is actively enabled while Defender is not active.
		if c.PostureReader != nil {
			if defenderActive, err := c.PostureReader.CheckRequirement(posture.RequirementDefenderActive); err == nil && !defenderActive {
				defSnap.ThirdPartyAVActive = true
			}
		}
		if c.DefenderReader != nil {
			qCtx, cancel := context.WithTimeout(ctx, defenderQueryTimeout)
			type defRes struct {
				st  shield.DefenderStatus
				err error
			}
			ch := make(chan defRes, 1)
			go func() {
				st, err := c.DefenderReader.ReadStatus(qCtx)
				ch <- defRes{st: st, err: err}
			}()
			select {
			case res := <-ch:
				if res.err != nil {
					defSnap.Error = res.err.Error()
				} else {
					defSnap.Status = &res.st
				}
			case <-qCtx.Done():
				defSnap.Error = qCtx.Err().Error()
			}
			cancel()
		} else {
			defSnap.Error = "defender status reader not configured"
		}
	}

	snap := SnapshotRecord{
		SchemaVersion: snapshotSchemaVersion,
		AgentVersion:  Version,
		CollectedAt:   collectedAt.Format(time.RFC3339),
		Hostname:      host,
		Posture: PostureSnapshot{
			Score:   score,
			Results: results,
		},
		Defender: defSnap,
	}
	if ctx.Err() == nil && c.OnSnapshot != nil {
		c.OnSnapshot(snap)
	}
	return snap
}

// RunOnce collects one snapshot and writes it as a JSON line to the daily log
// file in c.LogDir. If out is non-nil, the JSON line is also written to out.
func (c *Collector) RunOnce(ctx context.Context, out io.Writer) (SnapshotRecord, error) {
	rec := c.Collect(ctx)
	line, err := json.Marshal(rec)
	if err != nil {
		return rec, fmt.Errorf("marshal snapshot: %w", err)
	}
	line = append(line, '\n')

	if out != nil {
		if _, err := out.Write(line); err != nil {
			return rec, fmt.Errorf("write snapshot to output: %w", err)
		}
	}

	if strings.TrimSpace(c.LogDir) != "" {
		if err := c.appendLogLine(rec.CollectedAt, line); err != nil {
			return rec, err
		}
	}
	return rec, nil
}

// RunLoop executes one immediate collection and then repeats every interval
// until ctx is cancelled.
func (c *Collector) RunLoop(ctx context.Context, interval time.Duration, onError func(error)) {
	if interval <= 0 {
		interval = DefaultCheckInterval
	}

	if _, err := c.RunOnce(ctx, nil); err != nil && onError != nil {
		onError(err)
	}

	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if _, err := c.RunOnce(ctx, nil); err != nil && onError != nil {
				onError(err)
			}
		}
	}
}

func (c *Collector) appendLogLine(collectedAtRFC3339 string, line []byte) error {
	if c.LogRotator == nil {
		return fmt.Errorf("log rotator not initialized")
	}
	if _, err := c.LogRotator.Write(line); err != nil {
		return fmt.Errorf("write log: %w", err)
	}
	return c.LogRotator.Sync()
}

// Close closes the log rotator.
func (c *Collector) Close() error {
	if c.LogRotator != nil {
		return c.LogRotator.Close()
	}
	return nil
}
