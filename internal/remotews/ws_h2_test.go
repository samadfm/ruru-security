// SPDX-License-Identifier: AGPL-3.0-only

package remotews

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// An agent builds its TLS config from an HTTP client transport, which
// advertises h2. Dial must still negotiate HTTP/1.1 or the server answers in
// HTTP/2 frames and the handshake fails with a malformed HTTP response.
func TestDialNegotiatesHTTP11EvenWhenConfigAdvertisesH2(t *testing.T) {
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := Upgrade(w, r)
		if err != nil {
			return
		}
		_ = c.WriteBinary([]byte("hello"), time.Now().Add(2*time.Second))
		_ = c.Close(CloseNormal, "done")
	}))
	srv.EnableHTTP2 = true
	srv.StartTLS()
	defer srv.Close()

	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	cfg := &tls.Config{
		MinVersion: tls.VersionTLS12,
		RootCAs:    pool,
		NextProtos: []string{"h2", "http/1.1"},
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	url := "wss://" + strings.TrimPrefix(srv.URL, "https://") + "/ws"
	conn, _, err := Dial(ctx, url, http.Header{}, cfg)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer func() { _ = conn.Close(CloseNormal, "") }()
	got, err := conn.ReadBinary(1024, time.Now().Add(3*time.Second))
	if err != nil || string(got) != "hello" {
		t.Fatalf("ReadBinary = %q, %v", got, err)
	}
}
