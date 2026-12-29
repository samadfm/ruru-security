// SPDX-License-Identifier: AGPL-3.0-only

package enroll

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync"
	"testing"
	"time"

	srvenroll "github.com/ruru-security/ruru/internal/server/enroll"
)

const e2eToken = "tok_CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC"

type store struct {
	mu   sync.Mutex
	used int
}

func (s *store) ConsumeToken(_ context.Context, h [32]byte, _ time.Time) (srvenroll.TokenGrant, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if h != srvenroll.HashToken(e2eToken) || s.used >= 5 {
		return srvenroll.TokenGrant{}, errors.New("no")
	}
	s.used++
	return srvenroll.TokenGrant{TenantID: tenant}, nil
}
func (s *store) CreateDevice(context.Context, srvenroll.NewDevice) error { return nil }

type rig struct {
	ca  *srvenroll.CA
	srv *httptest.Server
	url Server
}

func newRig(t *testing.T, h func(e *srvenroll.Enroller) http.Handler) *rig {
	t.Helper()
	clock := func() time.Time { return time.Now() }
	ca, err := srvenroll.NewCA("Test MSP", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	e := &srvenroll.Enroller{CA: ca, Store: &store{}, Now: clock}
	skey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	scert, err := ca.IssueServer(&skey.PublicKey, []string{"localhost"}, []net.IP{net.ParseIP("127.0.0.1")}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if h == nil {
		h = func(e *srvenroll.Enroller) http.Handler { return e.Handler(nil) }
	}
	mux := http.NewServeMux()
	mux.Handle("/agent/v1/enroll", h(e))
	s := httptest.NewUnstartedServer(mux)
	s.TLS = &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{{Certificate: [][]byte{scert.Raw, ca.Cert.Raw}, PrivateKey: skey}}}
	s.StartTLS()
	t.Cleanup(s.Close)
	_, port, _ := net.SplitHostPort(s.Listener.Addr().String())
	p, _ := strconv.Atoi(port)
	return &rig{ca: ca, srv: s, url: Server{Host: "127.0.0.1", Port: uint16(p)}}
}

func client(t *testing.T, pin [32]byte, servers ...Server) (*Client, *Selector, *ecdsa.PrivateKey) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	b := &Bundle{Format: 1, TenantID: tenant, Servers: servers, CAPin: pin, Token: e2eToken, ExpiresAt: time.Now().Add(time.Hour)}
	c := &Client{Bundle: b, Key: key, Hostname: "SAM-PC", Now: time.Now,
		HTTPClient: func(_ Server, conf *tls.Config) *http.Client {
			return &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: conf}}
		}}
	sel := NewSelector(servers, Server{})
	sel.jitter = func() float64 { return 0 }
	return c, sel, key
}

func TestEndToEndEnroll(t *testing.T) {
	r := newRig(t, nil)
	c, sel, _ := client(t, r.ca.Pin(), r.url)
	id, err := c.Enroll(context.Background(), sel)
	if err != nil {
		t.Fatal(err)
	}
	if id.TenantID != tenant || id.DeviceID == "" || id.Status != "active" || id.Server != r.url {
		t.Fatalf("identity %+v", id)
	}
}

func TestFailoverToSecondAddress(t *testing.T) {
	r := newRig(t, nil)
	dead := Server{Host: "127.0.0.1", Port: 1} // nothing listens here
	c, sel, _ := client(t, r.ca.Pin(), dead, r.url)
	id, err := c.Enroll(context.Background(), sel)
	if err != nil || id.Server != r.url {
		t.Fatalf("failover: %v %v", id, err)
	}
	if lg, _ := sel.LastGood(); lg != r.url {
		t.Fatal("working address not remembered")
	}
}

func TestRogueServerWithOtherCA(t *testing.T) {
	genuine := newRig(t, nil)
	rogue := newRig(t, nil) // valid TLS, but a different installation CA
	c, sel, _ := client(t, genuine.ca.Pin(), rogue.url)
	if _, err := c.Enroll(context.Background(), sel); err == nil {
		t.Fatal("agent enrolled with a server from another installation")
	}
}

func TestMaliciousServerResponses(t *testing.T) {
	cases := map[string]func(res map[string]any, ca *srvenroll.CA){
		"cert for another key": func(res map[string]any, ca *srvenroll.CA) {
			other, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			e := &srvenroll.Enroller{CA: ca, Store: &store{}, Now: time.Now}
			r2, _ := e.Enroll(context.Background(), srvenroll.Request{Token: e2eToken, CSRPEM: csrPEM(other)})
			res["cert_pem"] = r2.CertPEM
		},
		"other tenant claimed": func(res map[string]any, _ *srvenroll.CA) {
			res["tenant_id"] = "22222222-2222-2222-2222-222222222222"
		},
		"device id mismatch": func(res map[string]any, _ *srvenroll.CA) { res["device_id"] = "someone-else" },
		"bad status":         func(res map[string]any, _ *srvenroll.CA) { res["status"] = "admin" },
		"CA swapped":         func(res map[string]any, _ *srvenroll.CA) { res["ca_pem"] = []byte("x") },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			r := newRig(t, func(e *srvenroll.Enroller) http.Handler {
				return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
					rec := httptest.NewRecorder()
					e.Handler(nil).ServeHTTP(rec, req)
					var res map[string]any
					_ = json.Unmarshal(rec.Body.Bytes(), &res)
					mutate(res, e.CA)
					_ = json.NewEncoder(w).Encode(res)
				})
			})
			c, sel, _ := client(t, r.ca.Pin(), r.url)
			if _, err := c.Enroll(context.Background(), sel); !errors.Is(err, ErrResponse) {
				t.Fatalf("accepted malicious response: %v", err)
			}
		})
	}
}

func TestWrongPin(t *testing.T) {
	r := newRig(t, nil)
	var bad [32]byte
	c, sel, _ := client(t, bad, r.url)
	if _, err := c.Enroll(context.Background(), sel); err == nil {
		t.Fatal("wrong pin accepted")
	}
}

func csrPEM(k *ecdsa.PrivateKey) []byte {
	der, _ := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, k)
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})
}
