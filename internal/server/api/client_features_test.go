// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"context"
	"testing"
)

// featureOverrideStore wraps MemStore and adds per Client feature overrides so
// clientFeatureEnabled can be exercised through the real Server method.
type featureOverrideStore struct {
	*MemStore
	overrides map[string]bool
}

func (s *featureOverrideStore) ListClientFeatureOverrides(_ context.Context, _ string) (map[string]bool, error) {
	return s.overrides, nil
}

func (s *featureOverrideStore) SetClientFeatureOverride(_ context.Context, _, flag string, enabled bool, _ string) error {
	s.overrides[flag] = enabled
	return nil
}

func TestEffectiveClientFeaturesNeverExceedInstallation(t *testing.T) {
	flags := FeatureFlags{Vault: false, RansomwareRestore: true}
	got := effectiveClientFeatures(flags, map[string]bool{"vault": true, "ransomware_restore": false, "rmm": false})
	byKey := map[string]ClientFeature{}
	for _, f := range got {
		byKey[f.Key] = f
	}
	if byKey["vault"].Enabled {
		t.Fatal("a Client override must not enable a feature the installation does not offer")
	}
	if byKey["ransomware_restore"].Enabled {
		t.Fatal("a Client can switch an offered feature off")
	}
	if !byKey["software_install"].Offered && byKey["software_install"].Enabled {
		t.Fatal("not offered must mean not enabled")
	}
	if byKey["rmm"].Enabled {
		t.Fatal("rmm was switched off for this Client")
	}
	if !byKey["remote_desktop"].Enabled {
		t.Fatal("features without an installation flag follow the Client default of on")
	}
	if len(got) != len(ClientFeatureKeys) {
		t.Fatalf("expected %d rows, got %d", len(ClientFeatureKeys), len(got))
	}
}

func TestClientFeatureEnabledFalseWhenClientOverrideOff(t *testing.T) {
	ctx := context.Background()
	store := &featureOverrideStore{MemStore: NewMemStore(), overrides: map[string]bool{"vault": false}}
	if _, err := store.SetFeatureFlag(ctx, "vault", true, "admin"); err != nil {
		t.Fatal(err)
	}
	srv := &Server{deps: Dependencies{Store: store}}
	if got := srv.clientFeatureEnabled(ctx, "tenant-a", "vault"); got {
		t.Fatal("clientFeatureEnabled returned true when the Client override is off and the installation offers the feature")
	}
}

func TestClientFeatureEnabledTrueWhenInstallationOnAndNoOverride(t *testing.T) {
	ctx := context.Background()
	store := &featureOverrideStore{MemStore: NewMemStore(), overrides: map[string]bool{}}
	if _, err := store.SetFeatureFlag(ctx, "software_install", true, "admin"); err != nil {
		t.Fatal(err)
	}
	srv := &Server{deps: Dependencies{Store: store}}
	if got := srv.clientFeatureEnabled(ctx, "tenant-a", "software_install"); !got {
		t.Fatal("clientFeatureEnabled returned false when the installation flag is on and no Client override exists")
	}
}
