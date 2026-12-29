// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"crypto/tls"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	agentenroll "github.com/ruru-security/ruru/internal/agent/enroll"
	serverenroll "github.com/ruru-security/ruru/internal/server/enroll"
)

func TestAgentGatewayNegotiatesHybridPostQuantumKeyExchange(t *testing.T) {
	ca, err := serverenroll.NewCA("test", time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	serverTLS, _, _, err := buildServerTLSConfig(ca, nil, nil, tls.NoClientCert, []string{"http/1.1"})
	if err != nil {
		t.Fatal(err)
	}
	clientTLS := agentenroll.PinnedTLSConfig(ca.Pin(), "127.0.0.1", time.Now)
	assertNegotiatedCurve(t, serverTLS, clientTLS)
}

func TestConsoleListenerNegotiatesHybridPostQuantumKeyExchange(t *testing.T) {
	var nets []*net.IPNet
	for _, addr := range mustInterfaceAddrs(t) {
		ipNet, ok := addr.(*net.IPNet)
		if ok && ipNet.IP != nil {
			bits := 128
			if ipNet.IP.To4() != nil {
				bits = 32
			}
			nets = append(nets, &net.IPNet{IP: ipNet.IP, Mask: net.CIDRMask(bits, bits)})
		}
	}
	names := []string{"localhost"}
	if hostname, err := os.Hostname(); err == nil && strings.TrimSpace(hostname) != "" {
		hostname = strings.ToLower(strings.TrimSpace(hostname))
		names = append(names, hostname)
		if !strings.Contains(hostname, ".") && hostname != "localhost" {
			names = append(names, hostname+".local")
		}
	}
	ca, err := serverenroll.NewConsoleCA("test", names, nets, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	serverTLS, _, _, err := buildConsoleTLSConfig(ca, nil, nil, []string{"http/1.1"})
	if err != nil {
		t.Fatal(err)
	}
	clientTLS := agentenroll.PinnedTLSConfig(ca.Pin(), "127.0.0.1", time.Now)
	assertNegotiatedCurve(t, serverTLS, clientTLS)
}

func mustInterfaceAddrs(t *testing.T) []net.Addr {
	t.Helper()
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		t.Fatal(err)
	}
	return addrs
}

func assertNegotiatedCurve(t *testing.T, serverTLS, clientTLS *tls.Config) {
	t.Helper()
	listener, err := tls.Listen("tcp", "127.0.0.1:0", serverTLS)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()

	serverDone := make(chan error, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			serverDone <- err
			return
		}
		defer conn.Close()
		tlsConn, ok := conn.(*tls.Conn)
		if !ok {
			serverDone <- errUnexpectedConnType
			return
		}
		serverDone <- tlsConn.Handshake()
	}()

	conn, err := tls.Dial("tcp", listener.Addr().String(), clientTLS)
	if err != nil {
		t.Fatal(err)
	}
	state := conn.ConnectionState()
	if err := conn.Close(); err != nil {
		t.Fatal(err)
	}
	if err := <-serverDone; err != nil {
		t.Fatalf("server handshake failed: %v", err)
	}
	if state.CurveID != tls.X25519MLKEM768 {
		t.Fatalf("negotiated curve = %v, want %v", state.CurveID, tls.X25519MLKEM768)
	}
}

var errUnexpectedConnType = &unexpectedConnTypeError{}

type unexpectedConnTypeError struct{}

func (*unexpectedConnTypeError) Error() string { return "listener accepted a non TLS connection" }
