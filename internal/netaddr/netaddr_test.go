// SPDX-License-Identifier: AGPL-3.0-only
package netaddr

import (
	"net"
	"runtime"
	"testing"
)

func TestSelectAddressesFixtures(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name           string
		adapters       []RawAdapter
		routes         []DefaultRoute
		wantPrimaryIP  string
		wantPrimaryNIC string
		wantVirtual    map[string]bool
	}{
		{
			name: "normal LAN with loopback",
			adapters: []RawAdapter{
				{
					Index:     1,
					Name:      "Loopback Pseudo-Interface 1",
					Up:        true,
					Loopback:  true,
					Addresses: []string{"127.0.0.1/8", "::1/128"},
				},
				{
					Index:       4,
					Name:        "Ethernet",
					Description: "Realtek PCIe GbE Family Controller",
					MAC:         "00:11:22:33:44:55",
					Up:          true,
					Addresses:   []string{"fe80::1234/64", "192.168.1.50/24"},
				},
			},
			routes: []DefaultRoute{
				{InterfaceIndex: 4, NextHop: "192.168.1.1", Metric: 25, IsBest: true},
			},
			wantPrimaryIP:  "192.168.1.50",
			wantPrimaryNIC: "Ethernet",
			wantVirtual: map[string]bool{
				"Loopback Pseudo-Interface 1": true,
				"Ethernet":                    false,
			},
		},
		{
			name: "Docker plus WSL plus Hyper-V host (owner PC pattern)",
			adapters: []RawAdapter{
				{
					Index:       10,
					Name:        "vEthernet (Default Switch)",
					Description: "Hyper-V Virtual Ethernet Adapter",
					Up:          true,
					Addresses:   []string{"172.26.16.1/20", "fe80::1/64"},
				},
				{
					Index:       12,
					Name:        "vEthernet (WSL (Hyper-V firewall))",
					Description: "Hyper-V Virtual Ethernet Adapter #2",
					Up:          true,
					Addresses:   []string{"172.29.224.1/20"},
				},
				{
					Index:       14,
					Name:        "docker0",
					Description: "Docker Bridge",
					Up:          true,
					Addresses:   []string{"172.17.0.1/16"},
				},
				{
					Index:       7,
					Name:        "Wi-Fi",
					Description: "Intel(R) Wi-Fi 6 AX201 160MHz",
					Up:          true,
					Addresses:   []string{"fe80::aa:bb/64", "192.168.77.15/24"},
				},
				{
					Index:       8,
					Name:        "Ethernet 2",
					Description: "VirtualBox Host-Only Ethernet Adapter",
					Up:          true,
					Addresses:   []string{"192.168.56.1/24"},
				},
			},
			routes: []DefaultRoute{
				{InterfaceIndex: 7, NextHop: "192.168.77.1", Metric: 35, IsBest: true},
			},
			wantPrimaryIP:  "192.168.77.15",
			wantPrimaryNIC: "Wi-Fi",
			wantVirtual: map[string]bool{
				"vEthernet (Default Switch)":         true,
				"vEthernet (WSL (Hyper-V firewall))": true,
				"docker0":                            true,
				"Ethernet 2":                         true,
				"Wi-Fi":                              false,
			},
		},
		{
			name: "VPN up with lower route metric than physical LAN",
			adapters: []RawAdapter{
				{
					Index:       20,
					Name:        "wg0",
					Description: "WireGuard Tunnel",
					Up:          true,
					Addresses:   []string{"10.8.0.2/32"},
				},
				{
					Index:       21,
					Name:        "OpenVPN TAP",
					Description: "TAP-Windows Adapter V9",
					Up:          true,
					Addresses:   []string{"10.9.0.14/24"},
				},
				{
					Index:       5,
					Name:        "Ethernet",
					Description: "Intel(R) Ethernet Connection",
					Up:          true,
					Addresses:   []string{"192.168.77.20/24"},
				},
			},
			routes: []DefaultRoute{
				{InterfaceIndex: 20, NextHop: "0.0.0.0", Metric: 5, IsBest: true},
				{InterfaceIndex: 5, NextHop: "192.168.77.1", Metric: 25, IsBest: false},
			},
			wantPrimaryIP:  "192.168.77.20",
			wantPrimaryNIC: "Ethernet",
			wantVirtual: map[string]bool{
				"wg0":         true,
				"OpenVPN TAP": true,
				"Ethernet":    false,
			},
		},
		{
			name: "no default route falls back to non-virtual LAN and skips APIPA/virtual",
			adapters: []RawAdapter{
				{
					Index:       2,
					Name:        "Ethernet Unplugged",
					Description: "USB Ethernet",
					Up:          true,
					Addresses:   []string{"169.254.12.34/16", "fe80::99/64"},
				},
				{
					Index:       3,
					Name:        "VMware Network Adapter VMnet8",
					Description: "VMware Virtual Ethernet Adapter",
					Up:          true,
					Addresses:   []string{"192.168.180.1/24"},
				},
				{
					Index:       6,
					Name:        "Ethernet",
					Description: "Realtek Gaming GbE Family Controller",
					Up:          true,
					Addresses:   []string{"192.168.77.42/24"},
				},
			},
			routes:         nil,
			wantPrimaryIP:  "192.168.77.42",
			wantPrimaryNIC: "Ethernet",
			wantVirtual: map[string]bool{
				"Ethernet Unplugged":            true,
				"VMware Network Adapter VMnet8": true,
				"Ethernet":                      false,
			},
		},
		{
			name: "two physical NICs picks lowest default route metric",
			adapters: []RawAdapter{
				{
					Index:       3,
					Name:        "Wi-Fi",
					Description: "Intel Wi-Fi",
					Up:          true,
					Addresses:   []string{"192.168.77.90/24"},
				},
				{
					Index:       4,
					Name:        "Ethernet",
					Description: "Intel Ethernet",
					Up:          true,
					Addresses:   []string{"192.168.77.10/24"},
				},
			},
			routes: []DefaultRoute{
				{InterfaceIndex: 3, NextHop: "192.168.77.1", Metric: 55},
				{InterfaceIndex: 4, NextHop: "192.168.77.1", Metric: 25, IsBest: true},
			},
			wantPrimaryIP:  "192.168.77.10",
			wantPrimaryNIC: "Ethernet",
			wantVirtual: map[string]bool{
				"Wi-Fi":    false,
				"Ethernet": false,
			},
		},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			res := SelectAddresses(tc.adapters, tc.routes)
			if res.PrimaryIP != tc.wantPrimaryIP {
				t.Fatalf("PrimaryIP = %q, want %q (adapters=%+v)", res.PrimaryIP, tc.wantPrimaryIP, res.Adapters)
			}
			if res.PrimaryAdapter != tc.wantPrimaryNIC {
				t.Fatalf("PrimaryAdapter = %q, want %q", res.PrimaryAdapter, tc.wantPrimaryNIC)
			}
			if len(res.Adapters) == 0 || !res.Adapters[0].Primary || res.Adapters[0].Name != tc.wantPrimaryNIC {
				t.Fatalf("expected primary adapter %q first, got %+v", tc.wantPrimaryNIC, res.Adapters)
			}
			// Verify virtual flags and ordering (all non-virtual before virtual).
			seenVirtual := false
			gotVirtual := map[string]bool{}
			for _, a := range res.Adapters {
				gotVirtual[a.Name] = a.Virtual
				if a.Virtual {
					seenVirtual = true
					if a.Primary {
						t.Fatalf("virtual adapter %q marked primary", a.Name)
					}
				} else if seenVirtual {
					t.Fatalf("non-virtual adapter %q appeared after virtual adapter in ordered list", a.Name)
				}
			}
			for nic, wantV := range tc.wantVirtual {
				if gotVirtual[nic] != wantV {
					t.Errorf("adapter %q virtual = %v, want %v", nic, gotVirtual[nic], wantV)
				}
			}
		})
	}
}

func TestDiscoverLiveHost(t *testing.T) {
	res := Discover()
	t.Logf("Live Discover on %s: primary=%q (%s), total_adapters=%d", runtime.GOOS, res.PrimaryIP, res.PrimaryAdapter, len(res.Adapters))
	for _, a := range res.Adapters {
		t.Logf("  nic=%q desc=%q up=%v primary=%v virtual=%v(%s) defaultRoute=%v metric=%d ip=%q addrs=%v",
			a.Name, a.Description, a.Up, a.Primary, a.Virtual, a.VirtualReason, a.DefaultRoute, a.RouteMetric, a.PrimaryIP, a.Addresses)
	}
	if res.PrimaryIP != "" {
		ip := net.ParseIP(res.PrimaryIP)
		if ip == nil || IsNonPrimaryIP(ip) {
			t.Fatalf("live PrimaryIP %q is invalid or non-primary", res.PrimaryIP)
		}
	}
}

// TestA8VPNDefaultRouteReportsEgressAndPhysicalLANIPsSeparately proves A8:
// when a consumer VPN installs a metric-1 default route (0.0.0.0/0), the agent
// reports BOTH primary_egress_ip (the active VPN egress from GetBestRoute2) AND
// physical_lan_ips (all non-virtual Up NICs with a default gateway) separately
// so VPNs never blind the MSP to the machine's physical subnet.
func TestA8VPNDefaultRouteReportsEgressAndPhysicalLANIPsSeparately(t *testing.T) {
	t.Parallel()

	res := SelectAddresses(
		[]RawAdapter{
			{
				Index:       9,
				Name:        "wg0",
				Description: "WireGuard Tunnel",
				Up:          true,
				Addresses:   []string{"10.99.0.2/32"},
			},
			{
				Index:       12,
				Name:        "vEthernet (WSL)",
				Description: "Hyper-V Virtual Ethernet Adapter",
				Up:          true,
				Addresses:   []string{"172.29.64.1/20"},
			},
			{
				Index:       5,
				Name:        "Wi-Fi",
				Description: "Intel Wi-Fi 6E AX211",
				Up:          true,
				Addresses:   []string{"192.168.77.42/24"},
			},
			{
				Index:       4,
				Name:        "Ethernet",
				Description: "Intel I225-V Ethernet",
				Up:          true,
				Addresses:   []string{"192.168.77.15/24"},
			},
		},
		[]DefaultRoute{
			{InterfaceIndex: 9, NextHop: "10.99.0.1", Metric: 1, IsBest: true},
			{InterfaceIndex: 4, NextHop: "192.168.77.1", Metric: 10},
			{InterfaceIndex: 5, NextHop: "192.168.77.1", Metric: 25},
		},
	)

	if res.PrimaryEgressIP != "10.99.0.2" {
		t.Fatalf("PrimaryEgressIP = %q, want 10.99.0.2 (VPN default route)", res.PrimaryEgressIP)
	}
	if res.PrimaryIP != "192.168.77.15" {
		t.Fatalf("PrimaryIP = %q, want 192.168.77.15 (best physical NIC)", res.PrimaryIP)
	}
	if len(res.PhysicalLANIPs) != 2 || res.PhysicalLANIPs[0] != "192.168.77.15" || res.PhysicalLANIPs[1] != "192.168.77.42" {
		t.Fatalf("PhysicalLANIPs = %v, want [192.168.77.15 192.168.77.42]", res.PhysicalLANIPs)
	}
}
