// SPDX-License-Identifier: AGPL-3.0-only

package state

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ruru-security/ruru/internal/agent/enroll"
	srvenroll "github.com/ruru-security/ruru/internal/server/enroll"
)

const (
	tenant = "11111111-1111-1111-1111-111111111111"
	token  = "tok_DDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDD"
)

type oneStore struct{ used bool }

func (s *oneStore) ConsumeToken(_ context.Context, h [32]byte, _ time.Time) (srvenroll.TokenGrant, error) {
	if h != srvenroll.HashToken(token) || s.used {
		return srvenroll.TokenGrant{}, errors.New("no")
	}
	s.used = true
	return srvenroll.TokenGrant{TenantID: tenant}, nil
}
func (s *oneStore) CreateDevice(context.Context, srvenroll.NewDevice) error { return nil }

type server struct {
	ca   *srvenroll.CA
	addr string
}

// newServer runs enroll on /agent/v1/enroll and an mTLS protected /agent/v1/ping.
func newServer(t *testing.T) *server {
	t.Helper()
	ca, _ := srvenroll.NewCA("Test MSP", time.Now())
	en := &srvenroll.Enroller{CA: ca, Store: &oneStore{}, Now: time.Now}
	skey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	scert, _ := ca.IssueServer(&skey.PublicKey, []string{"localhost"}, []net.IP{net.ParseIP("127.0.0.1")}, time.Now())
	pool := x509.NewCertPool()
	pool.AddCert(ca.Cert)
	mux := http.NewServeMux()
	mux.Handle("/agent/v1/enroll", en.Handler(nil))
	mux.HandleFunc("/agent/v1/ping", func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 {
			http.Error(w, "client certificate required", http.StatusUnauthorized)
			return
		}
		_, _ = io.WriteString(w, r.TLS.VerifiedChains[0][0].Subject.CommonName)
	})
	s := httptest.NewUnstartedServer(mux)
	s.TLS = &tls.Config{MinVersion: tls.VersionTLS13, ClientAuth: tls.VerifyClientCertIfGiven, ClientCAs: pool,
		Certificates: []tls.Certificate{{Certificate: [][]byte{scert.Raw, ca.Cert.Raw}, PrivateKey: skey}}}
	s.StartTLS()
	t.Cleanup(s.Close)
	return &server{ca: ca, addr: s.Listener.Addr().String()}
}

func writeBundle(t *testing.T, dir string, srv *server, servers ...string) {
	pin := srv.ca.Pin()
	b, _ := json.Marshal(map[string]any{"format": 1, "tenant_id": tenant, "servers": servers,
		"ca_pin_sha256": hex.EncodeToString(pin[:]), "token": token, "expires_at": time.Now().Add(time.Hour)})
	// Simulate PowerShell writing a UTF-8 BOM.
	if err := os.WriteFile(filepath.Join(dir, BundleFileName), append([]byte("\xef\xbb\xbf"), b...), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestFirstStartEnrollSaveReloadAndSession(t *testing.T) {
	srv := newServer(t)
	dir := t.TempDir()
	writeBundle(t, dir, srv, "https://127.0.0.1:1", "https://"+srv.addr) // dead LAN address first
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	st := &Starter{Dir: dir, Key: key, Hostname: "SAM-PC", Now: time.Now}

	id, err := st.Ensure(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if id.TenantID != tenant || id.DeviceID == "" || id.LastGood != srv.addr {
		t.Fatalf("identity %+v", id)
	}
	if _, err := os.Stat(filepath.Join(dir, BundleFileName)); !os.IsNotExist(err) {
		t.Fatal("bundle with token was not removed after enrollment")
	}

	// Restart: loads from disk without contacting the Server (token is spent).
	again, err := st.Ensure(context.Background())
	if err != nil || again.DeviceID != id.DeviceID {
		t.Fatalf("reload: %v %v", again, err)
	}

	// Session: mutual TLS with the device certificate is accepted.
	host, _, _ := net.SplitHostPort(srv.addr)
	conf, _ := SessionTLSConfig(id, key, host, time.Now)
	hc := DefaultHTTPClient(enroll.Server{}, conf)
	resp, err := hc.Get("https://" + srv.addr + "/agent/v1/ping")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || string(body) != id.DeviceID {
		t.Fatalf("session: %d %s", resp.StatusCode, body)
	}
	// Without the device certificate the protected route refuses.
	bare := DefaultHTTPClient(enroll.Server{}, enroll.PinnedTLSConfig(id.CAPin, host, time.Now))
	r2, err := bare.Get("https://" + srv.addr + "/agent/v1/ping")
	if err != nil {
		t.Fatal(err)
	}
	r2.Body.Close()
	if r2.StatusCode != http.StatusUnauthorized {
		t.Fatalf("no client cert got %d", r2.StatusCode)
	}

	// A different device key (for example the TPM key was cleared) must not
	// silently reuse the old certificate.
	other, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if _, err := (&Starter{Dir: dir, Key: other, Now: time.Now}).Ensure(context.Background()); !errors.Is(err, ErrKeyMismatch) {
		t.Fatalf("key mismatch not detected: %v", err)
	}
}

func TestTamperedIdentityRefused(t *testing.T) {
	srv := newServer(t)
	dir := t.TempDir()
	writeBundle(t, dir, srv, "https://"+srv.addr)
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if _, err := (&Starter{Dir: dir, Key: key, Now: time.Now}).Ensure(context.Background()); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, FileName)
	raw, _ := os.ReadFile(path)
	edits := map[string]func(string) string{
		"other tenant":  func(s string) string { return strings.Replace(s, tenant, "22222222-2222-2222-2222-222222222222", 1) },
		"unknown field": func(s string) string { return strings.Replace(s, "{", `{"admin": true,`, 1) },
	}
	for name, edit := range edits {
		if err := os.WriteFile(path, []byte(edit(string(raw))), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := Load(dir, time.Now()); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	// A swapped CA (attacker points the agent at their own server) fails the pin.
	var id Identity
	_ = json.Unmarshal(raw, &id)
	evilCA, _ := srvenroll.NewCA("Evil", time.Now())
	id.CAPEM = evilCA.CertPEM()
	b, _ := json.Marshal(id)
	_ = os.WriteFile(path, b, 0o600)
	if _, err := Load(dir, time.Now()); err == nil {
		t.Error("swapped CA accepted")
	}
}

func TestNoBundleNoIdentity(t *testing.T) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if _, err := (&Starter{Dir: t.TempDir(), Key: key, Now: time.Now}).Ensure(context.Background()); err == nil {
		t.Fatal("started without identity or bundle")
	}
}

func TestApplyServerAddressesValidatesCapsAndKeepsEnrollmentFallback(t *testing.T) {
	srv := newServer(t)
	dir := t.TempDir()
	orig := "https://" + srv.addr
	writeBundle(t, dir, srv, orig)
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	id, err := (&Starter{Dir: dir, Key: key, Now: time.Now}).Ensure(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(id.EnrollmentServers) != 1 || id.EnrollmentServers[0] != orig {
		t.Fatalf("EnrollmentServers = %v, want [%s]", id.EnrollmentServers, orig)
	}

	// Invalid entries only -> no change.
	if changed, _ := id.ApplyServerAddresses([]string{"http://plain.example.com:8443", "https://*.bad.example:8443", "not a url"}); changed {
		t.Fatal("expected invalid addresses to be ignored")
	}

	// Mix of valid + invalid + >8 addresses -> validated, capped at 8, and original enrollment address preserved at end.
	incoming := []string{
		"https://ruru1.example.com:8443",
		"http://insecure.example.com:8443",
		"https://ruru2.example.com:443",
		"https://ruru3.example.com:8443",
		"https://ruru4.example.com:8443",
		"https://ruru5.example.com:8443",
		"https://ruru6.example.com:8443",
		"https://ruru7.example.com:8443",
		"https://ruru8.example.com:8443",
		"https://ruru9.example.com:8443",
	}
	changed, merged := id.ApplyServerAddresses(incoming)
	if !changed {
		t.Fatal("expected ApplyServerAddresses to report changed")
	}
	if len(merged) != MaxServers {
		t.Fatalf("len(merged) = %d, want %d (%v)", len(merged), MaxServers, merged)
	}
	if merged[0] != "https://ruru1.example.com:8443" {
		t.Fatalf("first server = %q, want public address first", merged[0])
	}
	if merged[len(merged)-1] != orig {
		t.Fatalf("last server = %q, want original enrollment fallback %q", merged[len(merged)-1], orig)
	}

	// Applying the same list again is a no-op.
	if changed2, _ := id.ApplyServerAddresses(incoming); changed2 {
		t.Fatal("expected idempotent re-apply to report changed=false")
	}

	// Save & Load round-trip preserves EnrollmentServers and updated Servers.
	if err := Save(dir, id, time.Now()); err != nil {
		t.Fatal(err)
	}
	loaded, err := Load(dir, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if len(loaded.Servers) != MaxServers || loaded.Servers[len(loaded.Servers)-1] != orig {
		t.Fatalf("reloaded Servers = %v", loaded.Servers)
	}
	if len(loaded.EnrollmentServers) != 1 || loaded.EnrollmentServers[0] != orig {
		t.Fatalf("reloaded EnrollmentServers = %v", loaded.EnrollmentServers)
	}
}
