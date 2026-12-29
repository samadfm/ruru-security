// SPDX-License-Identifier: AGPL-3.0-only
package updater

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	agentenroll "github.com/ruru-security/ruru/internal/agent/enroll"
	"github.com/ruru-security/ruru/internal/release"
	serverenroll "github.com/ruru-security/ruru/internal/server/enroll"
)

func TestStagerPinnedDownloadVerifyAndSwapJournal(t *testing.T) {
	now := time.Now().UTC()
	ca, err := serverenroll.NewCA("Ruru Updater Test CA", now)
	if err != nil {
		t.Fatal(err)
	}
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leafCert, err := ca.IssueServer(&leafKey.PublicKey, []string{"localhost"}, []net.IP{net.ParseIP("127.0.0.1")}, now)
	if err != nil {
		t.Fatal(err)
	}

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	keys, err := release.NewKeySet(release.PinnedKey{KeyID: "rel-k1", PublicKey: pub})
	if err != nil {
		t.Fatal(err)
	}

	binPayload := []byte("verified-new-ruru-agent-binary")
	sum := sha256.Sum256(binPayload)
	mf := release.Manifest{
		Format:         1,
		ReleaseCounter: 2,
		Version:        "1.2.0",
		CreatedAt:      now.Format(time.RFC3339),
		ExpiresAt:      now.Add(180 * 24 * time.Hour).Format(time.RFC3339),
		KeyID:          "rel-k1",
		Artifacts: []release.Artifact{{
			OS:        "linux",
			Arch:      "amd64",
			Component: "ruru-agent",
			Filename:  "linux-amd64/ruru-agent",
			Size:      int64(len(binPayload)),
			SHA256:    hex.EncodeToString(sum[:]),
		}},
	}
	mfBytes, _ := json.Marshal(mf)
	sigBytes := ed25519.Sign(priv, mfBytes)

	tamperBin := false
	mux := http.NewServeMux()
	mux.HandleFunc("GET /agent/v1/releases/r1/manifest.json", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(mfBytes)
	})
	mux.HandleFunc("GET /agent/v1/releases/r1/manifest.sig", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(sigBytes)
	})
	mux.HandleFunc("GET /agent/v1/releases/r1/files/linux-amd64/ruru-agent", func(w http.ResponseWriter, _ *http.Request) {
		if tamperBin {
			_, _ = w.Write([]byte("tampered-new-ruru-agent-binary"))
			return
		}
		_, _ = w.Write(binPayload)
	})

	ts := httptest.NewUnstartedServer(mux)
	ts.TLS = &tls.Config{
		MinVersion: tls.VersionTLS13,
		Certificates: []tls.Certificate{{
			Certificate: [][]byte{leafCert.Raw, ca.Cert.Raw},
			PrivateKey:  leafKey,
		}},
	}
	ts.StartTLS()
	defer ts.Close()

	httpClient := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: agentenroll.PinnedTLSConfig(ca.Pin(), "127.0.0.1", func() time.Time { return now }),
		},
	}

	installDir := t.TempDir()
	dataDir := t.TempDir()
	stager := &Stager{
		InstallDir:    installDir,
		DataDir:       dataDir,
		Keys:          keys,
		HTTPClient:    httpClient,
		ServerBaseURL: ts.URL,
		GOOS:          "linux",
		GOARCH:        "amd64",
		Now:           func() time.Time { return now },
	}
	offer := Offer{
		ReleaseID:      "r1",
		KeyID:          "rel-k1",
		ReleaseCounter: 2,
		Version:        "1.2.0",
		ManifestPath:   "/agent/v1/releases/r1/manifest.json",
		SigPath:        "/agent/v1/releases/r1/manifest.sig",
		FilePathPrefix: "/agent/v1/releases/r1/files",
		ServerTime:     now,
	}

	// 1. Valid offer stages into installDir/.staging and writes swap_state.json.
	j, nextVer, err := stager.StageOffer(context.Background(), offer)
	if err != nil {
		t.Fatalf("StageOffer valid: %v", err)
	}
	if j.Phase != PhaseStaged || len(j.Components) != 1 || nextVer.MaxCounterByKey["rel-k1"] != 2 {
		t.Fatalf("unexpected journal/state: j=%+v next=%+v", j, nextVer)
	}
	loadedJ, err := ReadSwapJournal(filepath.Join(dataDir, "swap_state.json"))
	if err != nil || loadedJ == nil || loadedJ.Version != "1.2.0" {
		t.Fatalf("ReadSwapJournal = (%+v, %v)", loadedJ, err)
	}

	// 2. Tampered binary fails closed on SHA-256 mismatch.
	tamperBin = true
	_ = ClearSwapJournal(filepath.Join(dataDir, "swap_state.json"))
	if _, _, err := stager.StageOffer(context.Background(), offer); err == nil {
		t.Fatal("expected SHA-256 mismatch failure on tampered binary")
	}
	if _, err := os.Stat(filepath.Join(dataDir, "swap_state.json")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("swap_state.json must not be written when artifact verification fails")
	}

	// 3. Quarantined counter is refused immediately.
	tamperBin = false
	var st StateFile
	st.Quarantine("rel-k1", 2, "agent did not check in within 5 minutes")
	if err := SaveState(filepath.Join(dataDir, "updater-state.json"), st); err != nil {
		t.Fatal(err)
	}
	if _, _, err := stager.StageOffer(context.Background(), offer); !errors.Is(err, ErrCounterQuarantined) {
		t.Fatalf("expected ErrCounterQuarantined, got %v", err)
	}
}
