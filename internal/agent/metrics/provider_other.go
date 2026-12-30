//go:build !windows

// SPDX-License-Identifier: AGPL-3.0-only
package metrics

import "time"

type stubProvider struct{}

// NewOSProvider returns a minimal non-Windows provider.
func NewOSProvider() Provider {
	return stubProvider{}
}

func (stubProvider) Sample(now time.Time) (Sample, error) {
	return Sample{SampledAt: now.UTC()}, nil
}
