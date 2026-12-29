// SPDX-License-Identifier: AGPL-3.0-only

package enroll

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"net"
	"testing"
	"time"
)

func TestConsoleCAOnlySignsOwnNames(t *testing.T) {
	_, lan, _ := net.ParseCIDR("192.168.1.0/24")
	_, lo, _ := net.ParseCIDR("127.0.0.1/32")
	ca, err := NewConsoleCA("Test MSP", []string{"localhost", "sam-pc"}, []*net.IPNet{lan, lo}, now)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(ca.Cert)
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)

	good, err := ca.IssueConsole(&key.PublicKey, []string{"localhost", "sam-pc"}, []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("192.168.1.10")}, now)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"localhost", "sam-pc", "127.0.0.1", "192.168.1.10"} {
		if _, err := good.Verify(x509.VerifyOptions{Roots: roots, DNSName: name, CurrentTime: now}); err != nil {
			t.Errorf("own name %s rejected: %v", name, err)
		}
	}

	// A stolen console CA key used to forge a bank certificate must fail in
	// every client that honours name constraints (browsers and Go do).
	serial, _ := randomSerial()
	forged := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: "www.bank.co.nz"},
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour), DNSNames: []string{"www.bank.co.nz", "login.microsoftonline.com"},
		IPAddresses: []net.IP{net.ParseIP("8.8.8.8")}, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, forged, ca.Cert, &key.PublicKey, ca.signer)
	if err != nil {
		t.Fatal(err)
	}
	fc, _ := x509.ParseCertificate(der)
	for _, name := range []string{"www.bank.co.nz", "login.microsoftonline.com", "8.8.8.8"} {
		if _, err := fc.Verify(x509.VerifyOptions{Roots: roots, DNSName: name, CurrentTime: now}); err == nil {
			t.Errorf("forged certificate for %s accepted", name)
		}
	}

	// The unconstrained agent CA must never issue console certificates.
	agentCA, _ := NewCA("Test MSP", now)
	if _, err := agentCA.IssueConsole(&key.PublicKey, []string{"localhost"}, nil, now); err == nil {
		t.Error("agent CA issued a console certificate")
	}
}

func TestConsoleCARejectsWideScopes(t *testing.T) {
	_, widePublic, _ := net.ParseCIDR("8.0.0.0/8")
	_, allV4, _ := net.ParseCIDR("0.0.0.0/0")
	_, allV6, _ := net.ParseCIDR("::/0")
	bad := []struct {
		names []string
		nets  []*net.IPNet
	}{
		{nil, nil},
		{[]string{"*.example.com"}, nil},
		{[]string{".example.com"}, nil},
		{nil, []*net.IPNet{widePublic}},
		{nil, []*net.IPNet{allV4}},
		{nil, []*net.IPNet{allV6}},
	}
	for _, b := range bad {
		if _, err := NewConsoleCA("x", b.names, b.nets, now); err == nil {
			t.Errorf("accepted %v %v", b.names, b.nets)
		}
	}

	// RFC 1918 private + loopback ranges are explicitly allowed for A2 Console CA.
	var a2Nets []*net.IPNet
	for _, cidr := range []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "::1/128"} {
		_, n, _ := net.ParseCIDR(cidr)
		a2Nets = append(a2Nets, n)
	}
	if _, err := NewConsoleCA("A2 Test", []string{"localhost", "ruru-host"}, a2Nets, now); err != nil {
		t.Fatalf("NewConsoleCA refused valid A2 RFC1918/loopback ranges: %v", err)
	}
}
