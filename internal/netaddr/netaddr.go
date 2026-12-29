// SPDX-License-Identifier: AGPL-3.0-only

// Package netaddr classifies host network adapters and selects the primary
// routable address using OS routing tables (default route with lowest metric)
// while tagging virtual, loopback, link-local, and tunnel interfaces (B-004).
package netaddr

import (
	"net"
	"sort"
	"strings"
)

// RawAdapter is an OS-collected network interface before classification.
type RawAdapter struct {
	Index       int
	Name        string
	Description string
	MAC         string
	Up          bool
	Loopback    bool
	Addresses   []string // IP or CIDR strings
}

// DefaultRoute represents an OS default route (0.0.0.0/0 or ::/0).
type DefaultRoute struct {
	InterfaceIndex int
	NextHop        string
	Metric         uint32
	IsBest         bool // Set when confirmed by GetBestRoute2 or primary route probe.
}

// Adapter is a classified, ordered network interface for agent reports and UI.
type Adapter struct {
	Index         int      `json:"index,omitempty"`
	Name          string   `json:"name"`
	Description   string   `json:"description,omitempty"`
	MAC           string   `json:"mac,omitempty"`
	Up            bool     `json:"up"`
	Primary       bool     `json:"primary"`
	Virtual       bool     `json:"virtual"`
	VirtualReason string   `json:"virtual_reason,omitempty"`
	DefaultRoute  bool     `json:"default_route,omitempty"`
	RouteMetric   uint32   `json:"route_metric,omitempty"`
	PrimaryIP     string   `json:"primary_ip,omitempty"`
	Addresses     []string `json:"addresses,omitempty"`
}

// Result holds the selected primary address, active egress IP, physical LAN IPs,
// and deterministically ordered adapters (B-004, A8).
type Result struct {
	PrimaryIP       string
	PrimaryEgressIP string   // Best default-route egress IP (from GetBestRoute2 / lowest metric, incl. VPN)
	PhysicalLANIPs  []string // Non-virtual Up NICs with a default gateway so VPNs never blind physical subnet
	PrimaryAdapter  string
	Adapters        []Adapter
}

// Discover inspects live OS interfaces and routing tables without shelling out.
func Discover() Result {
	raw, routes := discoverOS()
	return SelectAddresses(raw, routes)
}

type routeInfo struct {
	metric uint32
	isBest bool
}

// SelectAddresses classifies raw interfaces, marks virtual/tunnel/link-local
// adapters, chooses the primary non-virtual address from the lowest-metric
// default route (falling back to the best non-virtual Up interface if no
// default route exists), and returns adapters ordered with Primary first and
// virtual adapters last.
func SelectAddresses(raw []RawAdapter, routes []DefaultRoute) Result {
	routeByIdx := make(map[int]routeInfo, len(routes))
	for _, r := range routes {
		if r.InterfaceIndex <= 0 {
			continue
		}
		cur, exists := routeByIdx[r.InterfaceIndex]
		if !exists || r.Metric < cur.metric || (r.Metric == cur.metric && r.IsBest && !cur.isBest) {
			routeByIdx[r.InterfaceIndex] = routeInfo{
				metric: r.Metric,
				isBest: r.IsBest || cur.isBest,
			}
		}
	}

	adapters := make([]Adapter, 0, len(raw))
	for _, ra := range raw {
		orderedAddrs, bestIP := orderAdapterIPs(ra.Addresses)
		virt, reason := IsVirtualAdapter(ra.Name, ra.Description, ra.Loopback)
		if !virt && bestIP == "" && len(orderedAddrs) > 0 {
			// Only loopback or link-local (169.254.x.x / fe80::) addresses present.
			virt = true
			reason = "link-local-only"
		}
		ri, hasDefault := routeByIdx[ra.Index]
		adapters = append(adapters, Adapter{
			Index:         ra.Index,
			Name:          strings.TrimSpace(ra.Name),
			Description:   strings.TrimSpace(ra.Description),
			MAC:           strings.TrimSpace(ra.MAC),
			Up:            ra.Up,
			Virtual:       virt,
			VirtualReason: reason,
			DefaultRoute:  hasDefault,
			RouteMetric:   ri.metric,
			PrimaryIP:     bestIP,
			Addresses:     orderedAddrs,
		})
	}

	primaryIdx := pickPrimaryAdapter(adapters, routeByIdx)
	var res Result
	if primaryIdx >= 0 {
		adapters[primaryIdx].Primary = true
		res.PrimaryIP = adapters[primaryIdx].PrimaryIP
		res.PrimaryAdapter = adapters[primaryIdx].Name
	}

	// Deterministic order: Primary first, then non-virtual Up (default route +
	// lowest metric first), then non-virtual Down, then virtual adapters last.
	sort.SliceStable(adapters, func(i, j int) bool {
		a, b := adapters[i], adapters[j]
		if a.Primary != b.Primary {
			return a.Primary
		}
		if a.Virtual != b.Virtual {
			return !a.Virtual
		}
		if a.Up != b.Up {
			return a.Up
		}
		if a.DefaultRoute != b.DefaultRoute {
			return a.DefaultRoute
		}
		if a.DefaultRoute && b.DefaultRoute && a.RouteMetric != b.RouteMetric {
			return a.RouteMetric < b.RouteMetric
		}
		aHasIP, bHasIP := a.PrimaryIP != "", b.PrimaryIP != ""
		if aHasIP != bHasIP {
			return aHasIP
		}
		if a.Name != b.Name {
			return strings.ToLower(a.Name) < strings.ToLower(b.Name)
		}
		return a.Index < b.Index
	})

	res.Adapters = adapters
	res.PrimaryEgressIP = pickPrimaryEgressIP(adapters, routeByIdx, res.PrimaryIP)
	res.PhysicalLANIPs = collectPhysicalLANIPs(adapters)
	return res
}

// pickPrimaryEgressIP selects the active default-route egress IP (from
// GetBestRoute2 / lowest-metric default route) across ALL Up adapters,
// including active VPN/tunnel interfaces, falling back to fallbackPrimary (A8).
func pickPrimaryEgressIP(adapters []Adapter, routeByIdx map[int]routeInfo, fallbackPrimary string) string {
	bestIP := ""
	bestIsBest := false
	var bestMetric uint32 = ^uint32(0)
	bestIsV4 := false

	for _, a := range adapters {
		if !a.Up || !a.DefaultRoute || a.PrimaryIP == "" {
			continue
		}
		ip := net.ParseIP(a.PrimaryIP)
		if ip == nil || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified() {
			continue
		}
		isV4 := ip.To4() != nil
		ri := routeByIdx[a.Index]
		better := false
		if bestIP == "" {
			better = true
		} else if ri.isBest != bestIsBest {
			better = ri.isBest
		} else if a.RouteMetric != bestMetric {
			better = a.RouteMetric < bestMetric
		} else if isV4 != bestIsV4 {
			better = isV4
		}
		if better {
			bestIP = a.PrimaryIP
			bestIsBest = ri.isBest
			bestMetric = a.RouteMetric
			bestIsV4 = isV4
		}
	}
	if bestIP != "" {
		return bestIP
	}
	return fallbackPrimary
}

// collectPhysicalLANIPs returns deduplicated IP addresses from every non-virtual
// Up adapter that holds a default gateway, preserving adapter priority order (A8).
func collectPhysicalLANIPs(adapters []Adapter) []string {
	seen := make(map[string]struct{})
	out := make([]string, 0, len(adapters))
	for _, a := range adapters {
		if a.Virtual || !a.Up || !a.DefaultRoute || a.PrimaryIP == "" {
			continue
		}
		ip := net.ParseIP(a.PrimaryIP)
		if ip == nil || IsNonPrimaryIP(ip) {
			continue
		}
		if _, dup := seen[a.PrimaryIP]; dup {
			continue
		}
		seen[a.PrimaryIP] = struct{}{}
		out = append(out, a.PrimaryIP)
	}
	return out
}

func pickPrimaryAdapter(adapters []Adapter, routeByIdx map[int]routeInfo) int {
	bestIdx := -1
	bestTier := 99
	var bestMetric uint32 = ^uint32(0)
	bestIsBestRoute := false
	bestIsV4 := false

	for i, a := range adapters {
		if a.Virtual || !a.Up || a.PrimaryIP == "" {
			continue
		}
		ip := net.ParseIP(a.PrimaryIP)
		if ip == nil || IsNonPrimaryIP(ip) {
			continue
		}
		isV4 := ip.To4() != nil
		ri := routeByIdx[a.Index]

		// Tier 0: Non-virtual Up adapter holding a default route (lowest metric wins).
		// Tier 1: Non-virtual Up adapter with private RFC1918 IPv4 (no default route fallback).
		// Tier 2: Non-virtual Up adapter with any global IPv4/IPv6 (no default route fallback).
		tier := 2
		if a.DefaultRoute {
			tier = 0
		} else if isV4 && ip.IsPrivate() {
			tier = 1
		}

		better := false
		if bestIdx < 0 {
			better = true
		} else if tier != bestTier {
			better = tier < bestTier
		} else if tier == 0 {
			if a.RouteMetric != bestMetric {
				better = a.RouteMetric < bestMetric
			} else if ri.isBest != bestIsBestRoute {
				better = ri.isBest
			} else if isV4 != bestIsV4 {
				better = isV4
			} else if a.Index != adapters[bestIdx].Index {
				better = a.Index < adapters[bestIdx].Index
			}
		} else {
			if isV4 != bestIsV4 {
				better = isV4
			} else if !strings.EqualFold(a.Name, adapters[bestIdx].Name) {
				better = strings.ToLower(a.Name) < strings.ToLower(adapters[bestIdx].Name)
			}
		}

		if better {
			bestIdx = i
			bestTier = tier
			bestMetric = a.RouteMetric
			bestIsBestRoute = ri.isBest
			bestIsV4 = isV4
		}
	}
	return bestIdx
}

// IsVirtualAdapter reports whether an interface name or hardware description
// belongs to a virtual switch, container bridge, hypervisor, loopback, or VPN
// tunnel adapter that must never be picked as the host's primary LAN address.
func IsVirtualAdapter(name, description string, loopback bool) (bool, string) {
	if loopback {
		return true, "loopback"
	}
	n := strings.ToLower(strings.TrimSpace(name))
	d := strings.ToLower(strings.TrimSpace(description))
	combined := n + " " + d

	if n == "lo" || n == "lo0" || strings.Contains(combined, "loopback") {
		return true, "loopback"
	}

	// Exact/prefix interface names on Linux/macOS/Windows.
	prefixes := []struct {
		prefix string
		reason string
	}{
		{"vethernet", "hyper-v"},
		{"docker", "docker"},
		{"br-", "docker"},
		{"veth", "docker"},
		{"cni", "container"},
		{"flannel", "container"},
		{"cali", "container"},
		{"podman", "container"},
		{"virbr", "libvirt"},
		{"vmnet", "vmware"},
		{"vboxnet", "virtualbox"},
		{"wg", "wireguard"},
		{"utun", "tunnel"},
		{"tun", "tunnel"},
		{"tap", "tunnel"},
		{"tailscale", "vpn"},
		{"zt", "vpn"},
		{"wt0", "vpn"},
	}
	for _, p := range prefixes {
		if strings.HasPrefix(n, p.prefix) {
			return true, p.reason
		}
	}

	substrings := []struct {
		needle string
		reason string
	}{
		{"hyper-v", "hyper-v"},
		{"vethernet", "hyper-v"},
		{"wsl", "wsl"},
		{"docker", "docker"},
		{"vmware", "vmware"},
		{"virtualbox", "virtualbox"},
		{"vbox", "virtualbox"},
		{"wireguard", "wireguard"},
		{"wintun", "tunnel"},
		{"tap-windows", "tunnel"},
		{"tap adapter", "tunnel"},
		{"openvpn", "vpn"},
		{"tailscale", "vpn"},
		{"zerotier", "vpn"},
		{"netbird", "vpn"},
		{"nordlynx", "vpn"},
		{"fortissl", "vpn"},
		{"anyconnect", "vpn"},
		{"globalprotect", "vpn"},
		{"pangp", "vpn"},
		{"juniper", "vpn"},
		{"pulse secure", "vpn"},
		{"vpn", "vpn"},
		{"teredo", "tunnel"},
		{"isatap", "tunnel"},
		{"6to4", "tunnel"},
		{"bluetooth", "bluetooth"},
		{"virtual", "virtual"},
	}
	for _, s := range substrings {
		if strings.Contains(combined, s.needle) {
			return true, s.reason
		}
	}
	return false, ""
}

// IsNonPrimaryIP returns true for loopback, link-local (169.254.0.0/16, fe80::/10),
// multicast, and unspecified addresses that must never be selected as primary.
func IsNonPrimaryIP(ip net.IP) bool {
	if ip == nil {
		return true
	}
	return ip.IsLoopback() ||
		ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() ||
		ip.IsMulticast() ||
		ip.IsUnspecified()
}

// orderAdapterIPs deduplicates and orders addresses with routable IPv4 first,
// then routable IPv6, then link-local/loopback last, and returns the best
// non-virtual primary IP string (without CIDR suffix) if one exists.
func orderAdapterIPs(raw []string) ([]string, string) {
	type parsed struct {
		display string
		ipStr   string
		ip      net.IP
		rank    int
	}
	seen := make(map[string]struct{}, len(raw))
	items := make([]parsed, 0, len(raw))
	for _, entry := range raw {
		s := strings.TrimSpace(entry)
		if s == "" {
			continue
		}
		var ip net.IP
		if parsedIP, _, err := net.ParseCIDR(s); err == nil {
			ip = parsedIP
		} else {
			ip = net.ParseIP(s)
		}
		if ip == nil {
			continue
		}
		ipStr := ip.String()
		if _, dup := seen[ipStr]; dup {
			continue
		}
		seen[ipStr] = struct{}{}

		rank := 4
		if !IsNonPrimaryIP(ip) {
			if ip.To4() != nil {
				if ip.IsPrivate() {
					rank = 0
				} else {
					rank = 1
				}
			} else {
				rank = 2
			}
		} else if ip.IsLinkLocalUnicast() {
			rank = 3
		}
		items = append(items, parsed{display: s, ipStr: ipStr, ip: ip, rank: rank})
	}
	sort.Slice(items, func(i, j int) bool {
		if items[i].rank != items[j].rank {
			return items[i].rank < items[j].rank
		}
		return items[i].ipStr < items[j].ipStr
	})

	out := make([]string, 0, len(items))
	var bestIP string
	for _, it := range items {
		out = append(out, it.display)
		if bestIP == "" && !IsNonPrimaryIP(it.ip) {
			bestIP = it.ipStr
		}
	}
	return out, bestIP
}
