// SPDX-License-Identifier: AGPL-3.0-only
package updater

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/ruru-security/ruru/internal/release"
)

// Runner orchestrates the live ruru-agent-updater cycle (B-047 4d2):
// startup journal recovery, polling GET /agent/v1/policy for offered_release,
// staging via Stager, swapping via Swapper, and reporting rollbacks to
// POST /agent/v1/rollback.
type Runner struct {
	InstallDir      string
	DataDir         string
	ServerBaseURL   string
	Keys            release.KeySet
	HTTPClient      *http.Client
	Controller      ServiceController
	GOOS            string
	GOARCH          string
	BinaryBuildTime time.Time
	StopTimeout     time.Duration
	HealthTimeout   time.Duration
	Now             func() time.Time
}

func (r *Runner) swapper() *Swapper {
	return &Swapper{
		DataDir:        r.DataDir,
		Controller:     r.Controller,
		StopTimeout:    r.StopTimeout,
		HealthTimeout:  r.HealthTimeout,
		ReportRollback: r.PostRollback,
	}
}

// RecoverOnStartup reconciles swap_state.json after a crash or power loss.
func (r *Runner) RecoverOnStartup(ctx context.Context) (*SwapResult, error) {
	return r.swapper().RecoverOnStartup(ctx)
}

type policyOfferEnvelope struct {
	OfferedRelease *Offer `json:"offered_release"`
}

// PollPolicyOffer queries GET /agent/v1/policy over mTLS for an offered_release.
func (r *Runner) PollPolicyOffer(ctx context.Context) (*Offer, error) {
	if r.HTTPClient == nil || strings.TrimSpace(r.ServerBaseURL) == "" {
		return nil, nil
	}
	u := strings.TrimRight(r.ServerBaseURL, "/") + "/agent/v1/policy"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	resp, err := r.HTTPClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("updater: GET /agent/v1/policy returned HTTP %d", resp.StatusCode)
	}
	var env policyOfferEnvelope
	if err := json.NewDecoder(io.LimitReader(resp.Body, 256<<10)).Decode(&env); err != nil {
		return nil, err
	}
	return env.OfferedRelease, nil
}

// PostRollback reports a post-swap health failure to POST /agent/v1/rollback.
func (r *Runner) PostRollback(ctx context.Context, rep RollbackReport) error {
	if r.HTTPClient == nil || strings.TrimSpace(r.ServerBaseURL) == "" {
		return nil
	}
	raw, err := json.Marshal(rep)
	if err != nil {
		return err
	}
	u := strings.TrimRight(r.ServerBaseURL, "/") + "/agent/v1/rollback"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u, bytes.NewReader(raw))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := r.HTTPClient.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("updater: POST /agent/v1/rollback returned HTTP %d", resp.StatusCode)
	}
	return nil
}

// RunOnce checks for a pending local offer or polls GET /agent/v1/policy,
// stages the verified release, swaps binaries, runs the health check, and
// reports any rollback to the server.
func (r *Runner) RunOnce(ctx context.Context) (*SwapResult, error) {
	offerPath := filepath.Join(r.DataDir, "pending-offer.json")
	offer, err := ReadOfferFile(offerPath)
	if err != nil {
		return nil, err
	}
	if offer == nil {
		offer, err = r.PollPolicyOffer(ctx)
		if err != nil || offer == nil {
			return nil, err
		}
	}

	stager := &Stager{
		InstallDir:      r.InstallDir,
		DataDir:         r.DataDir,
		Keys:            r.Keys,
		HTTPClient:      r.HTTPClient,
		ServerBaseURL:   r.ServerBaseURL,
		GOOS:            r.GOOS,
		GOARCH:          r.GOARCH,
		BinaryBuildTime: r.BinaryBuildTime,
		Now:             r.Now,
	}
	journal, nextVer, err := stager.StageOffer(ctx, *offer)
	if err != nil {
		return nil, err
	}
	res, err := r.swapper().ApplyAndVerify(ctx, *journal, nextVer)
	_ = os.Remove(offerPath)
	if err != nil {
		return nil, err
	}
	return &res, nil
}
