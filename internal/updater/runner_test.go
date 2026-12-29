// SPDX-License-Identifier: AGPL-3.0-only
package updater

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/ruru-security/ruru/internal/release"
)

func TestRunnerPollPolicyStageSwapAndReportRollback(t *testing.T) {
	now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	keys, err := release.NewKeySet(release.PinnedKey{KeyID: "k1", PublicKey: pub})
	if err != nil {
		t.Fatal(err)
	}

	v2Bytes := []byte("agent-v2")
	v2Sum := sha256.Sum256(v2Bytes)
	mf := release.Manifest{
		Format:         1,
		ReleaseCounter: 2,
		Version:        "2.0.0",
		CreatedAt:      now.Format(time.RFC3339),
		ExpiresAt:      now.Add(180 * 24 * time.Hour).Format(time.RFC3339),
		KeyID:          "k1",
		Artifacts: []release.Artifact{{
			OS:        "linux",
			Arch:      "amd64",
			Component: "ruru-agent",
			Filename:  "linux-amd64/ruru-agent",
			Size:      int64(len(v2Bytes)),
			SHA256:    hex.EncodeToString(v2Sum[:]),
		}},
	}
	mfBytes, _ := json.Marshal(mf)
	sigBytes := ed25519.Sign(priv, mfBytes)

	var gotRollback *RollbackReport
	mux := http.NewServeMux()
	mux.HandleFunc("GET /agent/v1/policy", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"offered_release": Offer{
				ReleaseID:      "rel-2",
				KeyID:          "k1",
				ReleaseCounter: 2,
				Version:        "2.0.0",
				ManifestPath:   "/agent/v1/releases/rel-2/manifest.json",
				SigPath:        "/agent/v1/releases/rel-2/manifest.sig",
				FilePathPrefix: "/agent/v1/releases/rel-2/files",
				ServerTime:     now,
			},
		})
	})
	mux.HandleFunc("GET /agent/v1/releases/rel-2/manifest.json", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(mfBytes)
	})
	mux.HandleFunc("GET /agent/v1/releases/rel-2/manifest.sig", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(sigBytes)
	})
	mux.HandleFunc("GET /agent/v1/releases/rel-2/files/linux-amd64/ruru-agent", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(v2Bytes)
	})
	mux.HandleFunc("POST /agent/v1/rollback", func(w http.ResponseWriter, r *http.Request) {
		var rep RollbackReport
		if err := json.NewDecoder(r.Body).Decode(&rep); err != nil {
			http.Error(w, "bad", http.StatusBadRequest)
			return
		}
		gotRollback = &rep
		_, _ = w.Write([]byte(`{"ok":true,"release_paused":true}`))
	})

	srv := httptest.NewServer(mux)
	defer srv.Close()

	installDir := t.TempDir()
	dataDir := t.TempDir()
	targetBin := filepath.Join(installDir, "ruru-agent")
	_ = os.WriteFile(targetBin, []byte("agent-v1"), 0o600)

	ctrl := &fakeServiceController{healthErr: errors.New("self-test failed")}
	runner := &Runner{
		InstallDir:    installDir,
		DataDir:       dataDir,
		ServerBaseURL: srv.URL,
		Keys:          keys,
		HTTPClient:    srv.Client(),
		Controller:    ctrl,
		GOOS:          "linux",
		GOARCH:        "amd64",
		StopTimeout:   time.Second,
		HealthTimeout: time.Second,
		Now:           func() time.Time { return now },
	}

	res, err := runner.RunOnce(context.Background())
	if err != nil || res == nil || !res.RolledBack {
		t.Fatalf("RunOnce expected rollback: res=%+v err=%v", res, err)
	}
	if gotRollback == nil || gotRollback.ReleaseID != "rel-2" || gotRollback.ReleaseCounter != 2 {
		t.Fatalf("server did not receive rollback report: %+v", gotRollback)
	}
	gotBin, _ := os.ReadFile(targetBin)
	if string(gotBin) != "agent-v1" {
		t.Fatalf("target binary after rollback = %q, want agent-v1", string(gotBin))
	}
}
