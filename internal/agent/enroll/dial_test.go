// SPDX-License-Identifier: AGPL-3.0-only
package enroll_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"net"
	"strconv"
	"testing"
	"time"

	agentenroll "github.com/ruru-security/ruru/internal/agent/enroll"
	serverenroll "github.com/ruru-security/ruru/internal/server/enroll"
)

// TestStaggeredDialDeadFirstAddressAndIPFallback verifies B-052 R2.1 and R2.3:
//   - Dead/hanging first address is bypassed via staggered concurrent dial.
//   - Live second address dialed by IP (127.0.0.1) succeeds even though the server
//     leaf cert only lists a different IP (10.20.30.40) and DNSName, because the
//     pinned per-installation Ruru CA is the installation identity.
//   - A leaf issued by a different CA fails verification.
func TestStaggeredDialDeadFirstAddressAndIPFallback(t *testing.T) {
	now := time.Now().UTC()
	ca, err := serverenroll.NewCA("Ruru B-052 CA", now)
	if err != nil {
		t.Fatal(err)
	}
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	// Issue leaf for a different IP (10.20.30.40) and public DNS name (no 127.0.0.1 SAN).
	leafCert, err := ca.IssueServer(&leafKey.PublicKey, []string{"ruru.example.com"}, []net.IP{net.ParseIP("10.20.30.40")}, now)
	if err != nil {
		t.Fatal(err)
	}
	if len(leafCert.URIs) != 0 {
		t.Fatalf("expected no URI SANs on server leaf, got %v", leafCert.URIs)
	}

	// Dead/stalled listener 1: accepts TCP and never speaks TLS (simulates hairpin NAT blackhole).
	deadLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = deadLn.Close() }()
	go func() {
		for {
			c, err := deadLn.Accept()
			if err != nil {
				return
			}
			defer func() { _ = c.Close() }()
		}
	}()
	_, deadPortStr, _ := net.SplitHostPort(deadLn.Addr().String())
	deadPort, _ := strconv.Atoi(deadPortStr)

	// Live TLS 1.3 listener 2 on 127.0.0.1 (LAN IP fallback).
	liveTLSConf := &tls.Config{
		MinVersion: tls.VersionTLS13,
		Certificates: []tls.Certificate{{
			Certificate: [][]byte{leafCert.Raw, ca.Cert.Raw},
			PrivateKey:  leafKey,
		}},
	}
	liveLn, err := tls.Listen("tcp", "127.0.0.1:0", liveTLSConf)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = liveLn.Close() }()
	go func() {
		for {
			c, err := liveLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer func() { _ = conn.Close() }()
				_ = conn.(*tls.Conn).Handshake()
				time.Sleep(200 * time.Millisecond)
			}(c)
		}
	}()
	_, livePortStr, _ := net.SplitHostPort(liveLn.Addr().String())
	livePort, _ := strconv.Atoi(livePortStr)

	clientTLS := agentenroll.PinnedTLSConfig(ca.Pin(), "ruru.example.com", func() time.Time { return now })
	servers := []agentenroll.Server{
		{Host: "127.0.0.1", Port: uint16(deadPort)},
		{Host: "127.0.0.1", Port: uint16(livePort)},
	}

	start := time.Now()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	winner, conn, err := agentenroll.StaggeredDial(ctx, servers, clientTLS, 100*time.Millisecond)
	if err != nil {
		t.Fatalf("StaggeredDial failed: %v", err)
	}
	_ = conn.Close()
	elapsed := time.Since(start)
	if int(winner.Port) != livePort {
		t.Fatalf("winner port = %d, want livePort %d", winner.Port, livePort)
	}
	if elapsed > 2*time.Second {
		t.Fatalf("StaggeredDial took too long (%s); hairpin NAT stagger did not bypass dead address", elapsed)
	}

	// A leaf issued by a different CA must fail verification even if the IP/name matches.
	otherCA, err := serverenroll.NewCA("Wrong CA", now)
	if err != nil {
		t.Fatal(err)
	}
	otherKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	otherLeaf, err := otherCA.IssueServer(&otherKey.PublicKey, []string{"ruru.example.com"}, []net.IP{net.ParseIP("127.0.0.1")}, now)
	if err != nil {
		t.Fatal(err)
	}
	wrongLn, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		MinVersion: tls.VersionTLS13,
		Certificates: []tls.Certificate{{
			Certificate: [][]byte{otherLeaf.Raw, otherCA.Cert.Raw},
			PrivateKey:  otherKey,
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = wrongLn.Close() }()
	go func() {
		for {
			c, err := wrongLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer func() { _ = conn.Close() }()
				_ = conn.(*tls.Conn).Handshake()
			}(c)
		}
	}()
	_, wrongPortStr, _ := net.SplitHostPort(wrongLn.Addr().String())
	wrongPort, _ := strconv.Atoi(wrongPortStr)

	badCtx, badCancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer badCancel()
	if _, badConn, err := agentenroll.StaggeredDial(badCtx, []agentenroll.Server{{Host: "127.0.0.1", Port: uint16(wrongPort)}}, clientTLS, 100*time.Millisecond); err == nil {
		_ = badConn.Close()
		t.Fatal("expected leaf from a different CA to fail verification, but dial succeeded")
	}
}
