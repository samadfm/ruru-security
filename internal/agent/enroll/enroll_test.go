// SPDX-License-Identifier: AGPL-3.0-only

package enroll

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/ruru-security/ruru/internal/approval"
)

const tenant = "11111111-1111-1111-1111-111111111111"

var now = time.Date(2026, 12, 1, 20, 0, 0, 0, time.UTC)

func bundleJSONFor(servers ...string) []byte {
	b, _ := json.Marshal(map[string]any{
		"format": 1, "tenant_id": tenant, "servers": servers,
		"ca_pin_sha256": strings.Repeat("ab", 32),
		"token":         strings.Repeat("A", 40),
		"expires_at":    now.Add(24 * time.Hour),
	})
	return b
}

func TestParseBundle(t *testing.T) {
	b, err := ParseBundle(bundleJSONFor("https://192.168.1.10:8443", "https://Ruru.Example.co.nz", "https://192.168.1.10:8443"), now)
	if err != nil {
		t.Fatal(err)
	}
	want := []Server{{"192.168.1.10", 8443}, {"ruru.example.co.nz", 8443}}
	if len(b.Servers) != 2 || b.Servers[0] != want[0] || b.Servers[1] != want[1] {
		t.Fatalf("servers %v", b.Servers)
	}
	if _, err := ParseBundle(bundleJSONFor("https://a.example"), now.Add(48*time.Hour)); !errors.Is(err, ErrBundle) {
		t.Errorf("expired bundle: %v", err)
	}
	extra := []byte(strings.Replace(string(bundleJSONFor("https://a.example")), `"format":1`, `"format":1,"evil":true`, 1))
	if _, err := ParseBundle(extra, now); err == nil {
		t.Error("unknown field accepted")
	}
	if _, err := ParseBundle(append(bundleJSONFor("https://a.example"), []byte(`{}`)...), now); err == nil {
		t.Error("trailing data accepted")
	}
}

func TestParseBundleFormatV2WithAgentHashes(t *testing.T) {
	goodSum := strings.Repeat("cd", 32)
	rawV2, _ := json.Marshal(map[string]any{
		"format":        2,
		"tenant_id":     tenant,
		"servers":       []string{"https://192.168.77.15:8444"},
		"ca_pin_sha256": strings.Repeat("ab", 32),
		"token":         strings.Repeat("B", 40),
		"expires_at":    now.Add(24 * time.Hour),
		"agent_sha256": map[string]string{
			"windows/amd64": goodSum,
			"linux/amd64":   goodSum,
		},
	})
	b, err := ParseBundle(rawV2, now)
	if err != nil {
		t.Fatalf("ParseBundle v2: %v", err)
	}
	if b.Format != BundleFormatV2 || b.AgentSHA256["windows/amd64"] != goodSum {
		t.Fatalf("unexpected v2 bundle: %+v", b)
	}

	// Format 1 must reject agent_sha256.
	badV1, _ := json.Marshal(map[string]any{
		"format":        1,
		"tenant_id":     tenant,
		"servers":       []string{"https://192.168.77.15:8444"},
		"ca_pin_sha256": strings.Repeat("ab", 32),
		"token":         strings.Repeat("B", 40),
		"expires_at":    now.Add(24 * time.Hour),
		"agent_sha256":  map[string]string{"windows/amd64": goodSum},
	})
	if _, err := ParseBundle(badV1, now); !errors.Is(err, ErrBundle) {
		t.Fatalf("expected ErrBundle for v1 with agent_sha256, got %v", err)
	}

	// Unknown target or malformed hash must be rejected.
	badTarget, _ := json.Marshal(map[string]any{
		"format":        2,
		"tenant_id":     tenant,
		"servers":       []string{"https://192.168.77.15:8444"},
		"ca_pin_sha256": strings.Repeat("ab", 32),
		"token":         strings.Repeat("B", 40),
		"expires_at":    now.Add(24 * time.Hour),
		"agent_sha256":  map[string]string{"darwin/amd64": goodSum},
	})
	if _, err := ParseBundle(badTarget, now); !errors.Is(err, ErrBundle) {
		t.Fatalf("expected ErrBundle for unsupported hash target, got %v", err)
	}
}

func TestParseBundleFormatV2CACertPEMAndDownloadQuery(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Ruru Bundle Test CA"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(48 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	spkiSum := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
	pinHex := hex.EncodeToString(spkiSum[:])
	caPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))

	goodRaw, _ := json.Marshal(map[string]any{
		"format":        2,
		"tenant_id":     tenant,
		"servers":       []string{"https://192.168.77.15:8444"},
		"ca_pin_sha256": pinHex,
		"ca_cert_pem":   caPEM,
		"token":         strings.Repeat("C", 40),
		"expires_at":    now.Add(24 * time.Hour),
		"agent_sha256":  map[string]string{"windows/amd64": strings.Repeat("ef", 32)},
		"download_query": map[string]string{
			"windows/amd64": "exp=1800000000&sig=" + strings.Repeat("aa", 32),
		},
	})
	b, err := ParseBundle(goodRaw, now)
	if err != nil {
		t.Fatalf("ParseBundle valid v2 with ca_cert_pem & download_query: %v", err)
	}
	if b.CACertPEM != caPEM || b.DownloadQuery["windows/amd64"] == "" {
		t.Fatalf("missing parsed v2 fields: %+v", b)
	}

	// Mismatched ca_pin_sha256 vs ca_cert_pem MUST be rejected.
	badPinRaw, _ := json.Marshal(map[string]any{
		"format":        2,
		"tenant_id":     tenant,
		"servers":       []string{"https://192.168.77.15:8444"},
		"ca_pin_sha256": strings.Repeat("00", 32),
		"ca_cert_pem":   caPEM,
		"token":         strings.Repeat("C", 40),
		"expires_at":    now.Add(24 * time.Hour),
	})
	if _, err := ParseBundle(badPinRaw, now); !errors.Is(err, ErrBundle) {
		t.Fatalf("mismatched ca_cert_pem accepted: %v", err)
	}

	// Shell metacharacters in download_query MUST be rejected.
	badQueryRaw, _ := json.Marshal(map[string]any{
		"format":         2,
		"tenant_id":      tenant,
		"servers":        []string{"https://192.168.77.15:8444"},
		"ca_pin_sha256":  pinHex,
		"token":          strings.Repeat("C", 40),
		"expires_at":     now.Add(24 * time.Hour),
		"download_query": map[string]string{"windows/amd64": "exp=1&sig=aa;whoami"},
	})
	if _, err := ParseBundle(badQueryRaw, now); !errors.Is(err, ErrBundle) {
		t.Fatalf("unsafe download_query accepted: %v", err)
	}
}

func TestParseServer(t *testing.T) {
	good := map[string]Server{
		"https://192.168.1.10:8443":      {"192.168.1.10", 8443},
		"https://ruru.example.nz":        {"ruru.example.nz", 8443},
		"https://ruru.example.nz/":       {"ruru.example.nz", 8443},
		"https://[2001:db8::1]:9000":     {"2001:db8::1", 9000},
		"https://[::ffff:10.0.0.1]:8443": {"10.0.0.1", 8443},
		"https://RURU.example.NZ:443":    {"ruru.example.nz", 443},
	}
	for in, want := range good {
		got, err := ParseServer(in)
		if err != nil || got != want {
			t.Errorf("%s: got %v %v want %v", in, got, err, want)
		}
	}
	bad := []string{
		"http://ruru.example.nz", "ruru.example.nz", "https://user:pw@ruru.example.nz",
		"https://ruru.example.nz/path", "https://ruru.example.nz?x=1", "https://ruru.example.nz#f",
		"https://ruru.example.nz:0", "https://ruru.example.nz:65536", "https://ruru.example.nz:08443",
		"https://0.0.0.0", "https://224.0.0.1", "https://255.255.255.255", "https://[fe80::1%25eth0]",
		"https://-bad.example", "https://bad-.example", "https://exa_mple.nz", "https://1.2.3",
		"https://ruru.example.nz.", " https://ruru.example.nz", "https://xn--.example\u202e",
		"https://" + strings.Repeat("a", 64) + ".nz", "https://",
	}
	for _, in := range bad {
		if _, err := ParseServer(in); err == nil {
			t.Errorf("accepted %q", in)
		}
	}
	many := make([]string, MaxServers+1)
	for i := range many {
		many[i] = "https://a.example"
	}
	if _, err := ParseServers(many); err == nil {
		t.Error("too many servers accepted")
	}
}

func TestSelectorFailover(t *testing.T) {
	lan, pub := Server{"192.168.1.10", 8443}, Server{"ruru.example.nz", 8443}
	clock := now
	s := NewSelector([]Server{lan, pub}, Server{})
	s.now = func() time.Time { return clock }
	s.jitter = func() float64 { return 0 }

	if got, ok, _ := s.Next(); !ok || got != lan {
		t.Fatalf("first choice %v", got)
	}
	s.Failure(lan) // laptop left home
	if got, ok, _ := s.Next(); !ok || got != pub {
		t.Fatalf("failover %v", got)
	}
	s.Success(pub)
	if lg, _ := s.LastGood(); lg != pub {
		t.Fatalf("last good %v", lg)
	}
	// Remembered address is tried first even though LAN is listed first.
	clock = clock.Add(time.Hour)
	if got, _, _ := s.Next(); got != pub {
		t.Fatalf("remembered address not first: %v", got)
	}
	// Both down: wait time is reported, never a busy loop.
	s.Failure(pub)
	s.Failure(lan)
	if _, ok, wait := s.Next(); ok || wait <= 0 || wait > MaxBackoff {
		t.Fatalf("both down: ok=%v wait=%v", ok, wait)
	}
	// Backoff grows and is capped.
	for i := 0; i < 20; i++ {
		s.Failure(lan)
	}
	if d := s.state[0].notBefore.Sub(clock); d != MaxBackoff {
		t.Fatalf("backoff not capped: %v", d)
	}
	// Repeated failures stop preferring the old last good address.
	s.Failure(pub)
	s.Failure(pub)
	if _, ok := s.LastGood(); ok {
		t.Fatal("still prefers failing address")
	}
	s.Replace([]Server{pub})
	if got, ok, _ := NewSelector([]Server{pub}, pub).Next(); !ok || got != pub {
		t.Fatalf("replace %v", got)
	}
}

func TestSelectorJitterBounds(t *testing.T) {
	s := NewSelector([]Server{{"a.example", 8443}}, Server{})
	s.now = func() time.Time { return now }
	for i := 0; i < 1000; i++ {
		s.state[0] = addrState{failures: 5}
		s.Failure(Server{"a.example", 8443})
		d := s.state[0].notBefore.Sub(now)
		base := 32 * time.Second
		if d < time.Duration(float64(base)*0.8) || d > time.Duration(float64(base)*1.2) {
			t.Fatalf("jitter out of bounds: %v", d)
		}
	}
}

// root simulates the Owner's security key (Ed25519).
type root struct {
	key  approval.Key
	priv ed25519.PrivateKey
}

var rp = approval.RelyingParty{ID: "ruru.example.nz", Origin: "https://ruru.example.nz"}

func newRoot(t testing.TB) root {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	return root{approval.Key{AdminID: "owner", CredentialID: []byte("root"), Alg: approval.AlgEdDSA, PublicKey: pub}, priv}
}

func (r root) approve(challenge []byte) approval.Assertion {
	cd, _ := json.Marshal(map[string]any{"type": "webauthn.get", "challenge": base64.RawURLEncoding.EncodeToString(challenge), "origin": rp.Origin})
	h := sha256.Sum256([]byte(rp.ID))
	ad := append(h[:], 0x05, 0, 0, 0, 1)
	cdh := sha256.Sum256(cd)
	return approval.Assertion{CredentialID: r.key.CredentialID, AuthenticatorData: ad, ClientDataJSON: cd,
		Signature: ed25519.Sign(r.priv, append(append([]byte{}, ad...), cdh[:]...))}
}

func changeFile(t *testing.T, signer root, mutate func(map[string]any)) []byte {
	c := map[string]any{"tenant_id": tenant, "device_id": "dev-1", "version": 3,
		"servers": []string{"https://new.example.nz:8443"}, "issued_at": now.Add(-time.Hour), "expires_at": now.Add(24 * time.Hour)}
	if mutate != nil {
		mutate(c)
	}
	raw, _ := json.Marshal(c)
	f, _ := json.Marshal(ChangeFile{Change: raw, Approval: signer.approve(approval.AddressChangeChallenge(raw))})
	return f
}

func TestAddressChange(t *testing.T) {
	r := newRoot(t)
	ch, err := VerifyAddressChange(changeFile(t, r, nil), r.key, rp, tenant, "dev-1", 2, now)
	if err != nil || ch.Servers[0].Host != "new.example.nz" {
		t.Fatalf("valid change: %v %v", ch, err)
	}
	cases := map[string]struct {
		file []byte
		want error
	}{
		"rollback":     {changeFile(t, r, func(m map[string]any) { m["version"] = 2 }), ErrChangeRollback},
		"other device": {changeFile(t, r, func(m map[string]any) { m["device_id"] = "dev-2" }), ErrChangeDevice},
		"other tenant": {changeFile(t, r, func(m map[string]any) { m["tenant_id"] = "22222222-2222-2222-2222-222222222222" }), ErrChangeDevice},
		"expired":      {changeFile(t, r, func(m map[string]any) { m["expires_at"] = now.Add(-time.Minute) }), ErrChange},
		"too long":     {changeFile(t, r, func(m map[string]any) { m["expires_at"] = now.Add(40 * 24 * time.Hour) }), ErrChange},
		"bad address":  {changeFile(t, r, func(m map[string]any) { m["servers"] = []string{"http://new.example.nz"} }), ErrAddress},
		"wrong signer": {changeFile(t, newRoot(t), nil), ErrChange},
	}
	for name, c := range cases {
		if _, err := VerifyAddressChange(c.file, r.key, rp, tenant, "dev-1", 2, now); !errors.Is(err, c.want) {
			t.Errorf("%s: got %v want %v", name, err, c.want)
		}
	}
	// Server swaps the change after the Owner approved it.
	var f ChangeFile
	_ = json.Unmarshal(changeFile(t, r, nil), &f)
	f.Change = json.RawMessage(strings.Replace(string(f.Change), "new.example.nz", "evil.example.nz", 1))
	swapped, _ := json.Marshal(f)
	if _, err := VerifyAddressChange(swapped, r.key, rp, tenant, "dev-1", 2, now); err == nil {
		t.Error("swapped address accepted")
	}
}

func FuzzParseServer(f *testing.F) {
	for _, s := range []string{"https://a.example:8443", "https://[::1]", "https://1.1.1.1"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		srv, err := ParseServer(s)
		if err != nil {
			return
		}
		if srv.Port == 0 || srv.Host == "" || strings.ContainsAny(srv.Host, "/?#@ %") {
			t.Fatalf("unsafe server %+v from %q", srv, s)
		}
		// Round trip must be stable.
		again, err := ParseServer("https://" + srv.String())
		if err != nil || again != srv {
			t.Fatalf("round trip %q -> %+v -> %+v %v", s, srv, again, err)
		}
	})
}

func FuzzParseBundle(f *testing.F) {
	f.Add(bundleJSONFor("https://a.example"))
	f.Fuzz(func(t *testing.T, raw []byte) {
		b, err := ParseBundle(raw, now)
		if err == nil && (len(b.Servers) == 0 || len(b.Servers) > MaxServers || len(b.Token) < tokenMinLen) {
			t.Fatalf("invalid bundle accepted")
		}
	})
}
