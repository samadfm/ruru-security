// SPDX-License-Identifier: AGPL-3.0-only
package main

import (
	"crypto/tls"
	"net"
	"net/netip"
	"testing"
	"time"

	serverenroll "github.com/ruru-security/ruru/internal/server/enroll"
)

func TestTrustedProxiesRefusesWidePublicRangesR25(t *testing.T) {
	bad := []string{"0.0.0.0/0", "::/0", "8.0.0.0/8", "1.2.0.0/16"}
	for _, cidr := range bad {
		p := netip.MustParsePrefix(cidr)
		if err := validateTrustedProxies([]netip.Prefix{p}); err == nil {
			t.Errorf("validateTrustedProxies(%s) succeeded, want error (R2.5)", cidr)
		}
	}
	good := []string{"127.0.0.1/32", "10.0.0.0/24", "192.168.1.5/32", "fc00::/64"}
	for _, cidr := range good {
		p := netip.MustParsePrefix(cidr)
		if err := validateTrustedProxies([]netip.Prefix{p}); err != nil {
			t.Errorf("validateTrustedProxies(%s) failed: %v", cidr, err)
		}
	}
}

func TestAgentCertManagerHotReloadAndInterfaceChange(t *testing.T) {
	now := time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)
	ca, err := serverenroll.NewCA("Ruru Hot Reload CA", now)
	if err != nil {
		t.Fatal(err)
	}

	mgr, err := NewAgentCertManager(ca, nil, []net.IP{net.ParseIP("192.168.1.10")}, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	cert1, err := mgr.GetCertificate(&tls.ClientHelloInfo{})
	if err != nil || cert1 == nil || cert1.Leaf == nil {
		t.Fatalf("initial GetCertificate failed: %v", err)
	}

	// Reissue with a new public DNS name -> GetCertificate immediately returns the new leaf.
	if err := mgr.Reissue([]string{"ruru.example.com"}, []net.IP{net.ParseIP("192.168.1.10")}); err != nil {
		t.Fatalf("Reissue: %v", err)
	}
	cert2, _ := mgr.GetCertificate(&tls.ClientHelloInfo{})
	if cert2.Leaf.SerialNumber.Cmp(cert1.Leaf.SerialNumber) == 0 {
		t.Fatal("expected new leaf certificate serial after Reissue")
	}
	foundDNS := false
	for _, d := range cert2.Leaf.DNSNames {
		if d == "ruru.example.com" {
			foundDNS = true
		}
	}
	if !foundDNS {
		t.Fatalf("reissued leaf missing ruru.example.com SAN: %v", cert2.Leaf.DNSNames)
	}

	// Unchanged interface IPs -> no reissue.
	reissued, err := mgr.CheckInterfaceChange([]net.IP{net.ParseIP("192.168.1.10")})
	if err != nil || reissued {
		t.Fatalf("unchanged interface IPs: reissued=%v err=%v", reissued, err)
	}

	// Changed interface IP -> automatic reissue (R2.4).
	reissued, err = mgr.CheckInterfaceChange([]net.IP{net.ParseIP("192.168.1.99")})
	if err != nil || !reissued {
		t.Fatalf("changed interface IP: reissued=%v err=%v", reissued, err)
	}
	cert3, _ := mgr.GetCertificate(&tls.ClientHelloInfo{})
	if cert3.Leaf.SerialNumber.Cmp(cert2.Leaf.SerialNumber) == 0 {
		t.Fatal("expected new leaf certificate after interface IP change")
	}
}
