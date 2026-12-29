// SPDX-License-Identifier: AGPL-3.0-only

package enroll

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
)

var now = time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)

const tenantA = "11111111-1111-1111-1111-111111111111"

type memStore struct {
	mu      sync.Mutex
	tokens  map[[32]byte]*tok
	devices []NewDevice
}

type tok struct {
	grant   TokenGrant
	expires time.Time
	uses    int
	max     int
}

func (m *memStore) ConsumeToken(_ context.Context, h [32]byte, at time.Time) (TokenGrant, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	t, ok := m.tokens[h]
	if !ok || !at.Before(t.expires) || t.uses >= t.max {
		return TokenGrant{}, errors.New("no")
	}
	t.uses++
	return t.grant, nil
}

func (m *memStore) CreateDevice(_ context.Context, d NewDevice) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.devices = append(m.devices, d)
	return nil
}

const goodToken = "tok_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"

func setup(t *testing.T, max int, approval bool) (*Enroller, *memStore) {
	t.Helper()
	ca, err := NewCA("Test MSP", now)
	if err != nil {
		t.Fatal(err)
	}
	st := &memStore{tokens: map[[32]byte]*tok{HashToken(goodToken): {grant: TokenGrant{TenantID: tenantA, RequireApproval: approval}, expires: now.Add(time.Hour), max: max}}}
	return &Enroller{CA: ca, Store: st, Now: func() time.Time { return now }}, st
}

func csr(t *testing.T, key any, cn string, uris ...string) []byte {
	t.Helper()
	var us []*url.URL
	for _, u := range uris {
		p, _ := url.Parse(u)
		us = append(us, p)
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: cn}, URIs: us}, key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})
}

func TestEnrollAndMutualTLS(t *testing.T) {
	e, st := setup(t, 5, false)
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	// The CSR claims another tenant and device; both must be ignored.
	res, err := e.Enroll(context.Background(), Request{Token: goodToken, CSRPEM: csr(t, key, "evil", "urn:ruru:tenant:22222222-2222-2222-2222-222222222222", "urn:ruru:device:victim")})
	if err != nil {
		t.Fatal(err)
	}
	blk, _ := pem.Decode(res.CertPEM)
	cert, _ := x509.ParseCertificate(blk.Bytes)
	if res.TenantID != tenantA || cert.Subject.CommonName != res.DeviceID || len(cert.URIs) != 2 ||
		cert.URIs[0].String() != "urn:ruru:tenant:"+tenantA || cert.URIs[1].String() != "urn:ruru:device:"+res.DeviceID {
		t.Fatalf("identity not from server: %v %v", cert.Subject, cert.URIs)
	}
	if res.Status != "active" || len(st.devices) != 1 || st.devices[0].DeviceID != res.DeviceID {
		t.Fatalf("device record: %+v", st.devices)
	}
	if cert.NotAfter.Sub(cert.NotBefore) < DeviceValidity || cert.IsCA || cert.ExtKeyUsage[0] != x509.ExtKeyUsageClientAuth {
		t.Fatal("bad certificate profile")
	}

	// Real mutual TLS: Server cert for localhost and a LAN IP; agent pins the CA.
	skey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	scert, err := e.CA.IssueServer(&skey.PublicKey, []string{"localhost"}, []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("192.168.1.10")}, now)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(e.CA.Cert)
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{{Certificate: [][]byte{scert.Raw}, PrivateKey: skey}},
		ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: pool, Time: func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	got := make(chan string, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			got <- err.Error()
			return
		}
		tc := c.(*tls.Conn)
		if err := tc.Handshake(); err != nil {
			got <- err.Error()
			return
		}
		got <- tc.ConnectionState().PeerCertificates[0].Subject.CommonName
		_, _ = io.WriteString(tc, "ok")
		tc.Close()
	}()
	c, err := tls.Dial("tcp", ln.Addr().String(), &tls.Config{
		MinVersion: tls.VersionTLS13, RootCAs: pool, ServerName: "127.0.0.1",
		Certificates: []tls.Certificate{{Certificate: [][]byte{cert.Raw}, PrivateKey: key}}, Time: func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("agent could not connect: %v", err)
	}
	buf := make([]byte, 2)
	_, _ = io.ReadFull(c, buf)
	c.Close()
	if cn := <-got; cn != res.DeviceID {
		t.Fatalf("server saw %q", cn)
	}
	if pin := e.CA.Pin(); pin == ([32]byte{}) {
		t.Fatal("empty pin")
	}
}

func TestApprovalRequired(t *testing.T) {
	e, st := setup(t, 1, true)
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	res, err := e.Enroll(context.Background(), Request{Token: goodToken, CSRPEM: csr(t, key, "x")})
	if err != nil || res.Status != "pending" || st.devices[0].Status != "pending" {
		t.Fatalf("pending: %v %v", res, err)
	}
}

func TestEnrollRejects(t *testing.T) {
	e, _ := setup(t, 1, false)
	ec, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ec384, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	rk, _ := rsa.GenerateKey(rand.Reader, 2048)
	_, edk, _ := ed25519.GenerateKey(rand.Reader)
	good := csr(t, ec, "x")
	tampered := []byte(strings.Replace(string(good), "M", "N", 3))
	cases := []struct {
		name string
		req  Request
		want error
	}{
		{"unknown token", Request{Token: "tok_BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB", CSRPEM: good}, ErrToken},
		{"short token", Request{Token: "short", CSRPEM: good}, ErrToken},
		{"token with spaces", Request{Token: strings.Repeat("a b", 12), CSRPEM: good}, ErrToken},
		{"RSA key", Request{Token: goodToken, CSRPEM: csr(t, rk, "x")}, ErrCSR},
		{"P-384 key", Request{Token: goodToken, CSRPEM: csr(t, ec384, "x")}, ErrCSR},
		{"Ed25519 key", Request{Token: goodToken, CSRPEM: csr(t, edk, "x")}, ErrCSR},
		{"tampered CSR", Request{Token: goodToken, CSRPEM: tampered}, ErrCSR},
		{"2 PEM blocks", Request{Token: goodToken, CSRPEM: append(append([]byte{}, good...), good...)}, ErrCSR},
		{"certificate not CSR", Request{Token: goodToken, CSRPEM: e.CA.CertPEM()}, ErrCSR},
		{"empty", Request{Token: goodToken}, ErrCSR},
	}
	for _, c := range cases {
		if _, err := e.Enroll(context.Background(), c.req); !errors.Is(err, c.want) {
			t.Errorf("%s: got %v want %v", c.name, err, c.want)
		}
	}
	// A bad CSR must not burn the single use token.
	if _, err := e.Enroll(context.Background(), Request{Token: goodToken, CSRPEM: good}); err != nil {
		t.Fatalf("token was spent by a rejected CSR: %v", err)
	}
	if _, err := e.Enroll(context.Background(), Request{Token: goodToken, CSRPEM: good}); !errors.Is(err, ErrToken) {
		t.Fatal("single use token reused")
	}
}

func TestConcurrentTokenUse(t *testing.T) {
	e, st := setup(t, 3, false)
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			_, _ = e.Enroll(context.Background(), Request{Token: goodToken, CSRPEM: csr(t, k, "x")})
		}()
	}
	wg.Wait()
	if len(st.devices) != 3 {
		t.Fatalf("max uses 3, enrolled %d", len(st.devices))
	}
	seen := map[string]bool{}
	for _, d := range st.devices {
		if seen[d.DeviceID] {
			t.Fatal("duplicate device id")
		}
		seen[d.DeviceID] = true
	}
}

func TestExpiredToken(t *testing.T) {
	e, _ := setup(t, 5, false)
	e.Now = func() time.Time { return now.Add(2 * time.Hour) }
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if _, err := e.Enroll(context.Background(), Request{Token: goodToken, CSRPEM: csr(t, k, "x")}); !errors.Is(err, ErrToken) {
		t.Fatal("expired token accepted")
	}
}

func FuzzParseCSR(f *testing.F) {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, _ := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, k)
	f.Add(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}))
	f.Fuzz(func(t *testing.T, b []byte) {
		if pub, err := parseCSR(b); err == nil && pub.Curve != elliptic.P256() {
			t.Fatal("non P-256 key accepted")
		}
	})
}

func TestHandler(t *testing.T) {
	e, _ := setup(t, 5, false)
	h := e.Handler(nil)
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	body, _ := json.Marshal(Request{Token: goodToken, CSRPEM: csr(t, k, "x"), Hostname: "SAM-PC\u202e<script>"})
	do := func(method, ct string, b []byte) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, "/agent/v1/enroll", bytes.NewReader(b))
		if ct != "" {
			r.Header.Set("Content-Type", ct)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	if w := do(http.MethodPost, "application/json", body); w.Code != 200 {
		t.Fatalf("valid: %d %s", w.Code, w.Body)
	}
	if got := cleanHostname("SAM-PC\u202e<script>"); got != "SAM-PCscript" {
		t.Fatalf("hostname %q", got)
	}
	checks := map[string]struct {
		w    *httptest.ResponseRecorder
		code int
	}{
		"GET":           {do(http.MethodGet, "", nil), 405},
		"text body":     {do(http.MethodPost, "text/plain", body), 415},
		"too large":     {do(http.MethodPost, "application/json", bytes.Repeat([]byte("a"), MaxRequestBytes+10)), 413},
		"unknown field": {do(http.MethodPost, "application/json", []byte(`{"token":"x","admin":true}`)), 400},
		"trailing":      {do(http.MethodPost, "application/json", append(append([]byte{}, body...), '{', '}')), 400},
		"bad token":     {do(http.MethodPost, "application/json", []byte(`{"token":"`+strings.Repeat("Z", 40)+`"}`)), 403},
	}
	for n, c := range checks {
		if c.w.Code != c.code {
			t.Errorf("%s: got %d want %d", n, c.w.Code, c.code)
		}
		if c.code == 403 && !strings.Contains(c.w.Body.String(), "enrollment refused") {
			t.Errorf("%s: refusal leaks detail: %s", n, c.w.Body)
		}
	}
	lim := denyAll{}
	w := httptest.NewRecorder()
	e.Handler(lim).ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/agent/v1/enroll", bytes.NewReader(body)))
	if w.Code != 429 {
		t.Errorf("limiter ignored: %d", w.Code)
	}
}

type denyAll struct{}

func (denyAll) Allow(*http.Request) bool { return false }
