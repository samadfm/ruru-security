//go:build windows

// SPDX-License-Identifier: AGPL-3.0-only
package netaddr

import (
	"fmt"
	"net"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	iphlpapiDLL            = windows.NewLazySystemDLL("iphlpapi.dll")
	procGetIpForwardTable2 = iphlpapiDLL.NewProc("GetIpForwardTable2")
	procGetBestRoute2      = iphlpapiDLL.NewProc("GetBestRoute2")
	procFreeMibTable       = iphlpapiDLL.NewProc("FreeMibTable")
)

const (
	afUnspec = 0
	afInet   = 2
	afInet6  = 23
)

// sockaddrInet mirrors Windows SOCKADDR_INET (28 bytes, aligned to 4).
type sockaddrInet struct {
	Family uint16
	Data   [26]byte
}

// ipAddressPrefix mirrors Windows IP_ADDRESS_PREFIX (32 bytes).
type ipAddressPrefix struct {
	Prefix       sockaddrInet
	PrefixLength uint8
	_            [3]byte
}

// mibIPForwardRow2 mirrors Windows MIB_IPFORWARD_ROW2 (104 bytes on amd64/arm64).
type mibIPForwardRow2 struct {
	InterfaceLuid        uint64
	InterfaceIndex       uint32
	DestinationPrefix    ipAddressPrefix
	NextHop              sockaddrInet
	SitePrefixLength     uint8
	_                    [3]byte
	ValidLifetime        uint32
	PreferredLifetime    uint32
	Metric               uint32
	Protocol             uint32
	Loopback             uint8
	AutoconfigureAddress uint8
	Publish              uint8
	Immortal             uint8
	Age                  uint32
	Origin               uint32
}

// mibIPForwardTable2 mirrors Windows MIB_IPFORWARD_TABLE2 header.
type mibIPForwardTable2 struct {
	NumEntries uint32
	_          uint32
	Table      [1]mibIPForwardRow2
}

func discoverOS() ([]RawAdapter, []DefaultRoute) {
	adapters := discoverWindowsAdapters()
	routes := discoverWindowsDefaultRoutes()
	return adapters, routes
}

// discoverWindowsAdapters reads adapter friendly names, hardware descriptions,
// operational status, and unicast addresses via GetAdaptersAddresses (no WMI, no PowerShell).
func discoverWindowsAdapters() []RawAdapter {
	const flags = windows.GAA_FLAG_INCLUDE_PREFIX | windows.GAA_FLAG_SKIP_ANYCAST | windows.GAA_FLAG_SKIP_MULTICAST | windows.GAA_FLAG_SKIP_DNS_SERVER
	size := uint32(32 * 1024)
	var buf []byte
	for i := 0; i < 4; i++ {
		buf = make([]byte, size)
		// #nosec G103 -- GetAdaptersAddresses writes IP_ADAPTER_ADDRESSES linked list into caller buffer.
		aa := (*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0]))
		err := windows.GetAdaptersAddresses(windows.AF_UNSPEC, flags, 0, aa, &size)
		if err == nil {
			var out []RawAdapter
			for cur := aa; cur != nil; cur = cur.Next {
				idx := int(cur.IfIndex)
				if idx == 0 {
					idx = int(cur.Ipv6IfIndex)
				}
				name := windows.UTF16PtrToString(cur.FriendlyName)
				desc := windows.UTF16PtrToString(cur.Description)
				var mac string
				if cur.PhysicalAddressLength > 0 && int(cur.PhysicalAddressLength) <= len(cur.PhysicalAddress) {
					mac = net.HardwareAddr(cur.PhysicalAddress[:cur.PhysicalAddressLength]).String()
				}
				var addrs []string
				for ua := cur.FirstUnicastAddress; ua != nil; ua = ua.Next {
					if ip := ua.Address.IP(); ip != nil {
						if curPrefix := ua.OnLinkPrefixLength; curPrefix > 0 {
							addrs = append(addrs, fmt.Sprintf("%s/%d", ip.String(), curPrefix))
						} else {
							addrs = append(addrs, ip.String())
						}
					}
				}
				out = append(out, RawAdapter{
					Index:       idx,
					Name:        name,
					Description: desc,
					MAC:         mac,
					Up:          cur.OperStatus == windows.IfOperStatusUp,
					Loopback:    cur.IfType == windows.IF_TYPE_SOFTWARE_LOOPBACK,
					Addresses:   addrs,
				})
			}
			return out
		}
		if err != windows.ERROR_BUFFER_OVERFLOW {
			break
		}
	}
	return discoverStdlibAdapters()
}

func discoverStdlibAdapters() []RawAdapter {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	out := make([]RawAdapter, 0, len(ifaces))
	for _, iface := range ifaces {
		addrs, _ := iface.Addrs()
		ipList := make([]string, 0, len(addrs))
		for _, a := range addrs {
			ipList = append(ipList, a.String())
		}
		out = append(out, RawAdapter{
			Index:     iface.Index,
			Name:      iface.Name,
			MAC:       iface.HardwareAddr.String(),
			Up:        (iface.Flags & net.FlagUp) != 0,
			Loopback:  (iface.Flags & net.FlagLoopback) != 0,
			Addresses: ipList,
		})
	}
	return out
}

// discoverWindowsDefaultRoutes reads the Windows IPv4/IPv6 route table via
// GetIpForwardTable2 and cross-checks the active default route with GetBestRoute2.
func discoverWindowsDefaultRoutes() []DefaultRoute {
	var routes []DefaultRoute

	bestIdx, bestMetric, ok := queryBestRoute2IPv4()
	if ok {
		routes = append(routes, DefaultRoute{
			InterfaceIndex: bestIdx,
			Metric:         bestMetric,
			IsBest:         true,
		})
	}

	var tbl *mibIPForwardTable2
	// #nosec G103 -- GetIpForwardTable2 allocates a MIB_IPFORWARD_TABLE2 returned via out pointer.
	r1, _, _ := procGetIpForwardTable2.Call(uintptr(afUnspec), uintptr(unsafe.Pointer(&tbl)))
	if r1 != 0 || tbl == nil {
		return routes
	}
	defer func() {
		// #nosec G103 -- FreeMibTable frees the buffer allocated by GetIpForwardTable2.
		_, _, _ = procFreeMibTable.Call(uintptr(unsafe.Pointer(tbl)))
	}()

	count := int(tbl.NumEntries)
	if count <= 0 || count > 65536 {
		return routes
	}
	// #nosec G103 -- count is bounded to <= 65536 from tbl.NumEntries returned by GetIpForwardTable2.
	rows := unsafe.Slice(&tbl.Table[0], count)
	for i := range rows {
		row := &rows[i]
		if row.DestinationPrefix.PrefixLength != 0 || row.Loopback != 0 {
			continue
		}
		if row.DestinationPrefix.Prefix.Family != afInet && row.DestinationPrefix.Prefix.Family != afInet6 {
			continue
		}
		routes = append(routes, DefaultRoute{
			InterfaceIndex: int(row.InterfaceIndex),
			NextHop:        parseSockaddrInetIP(row.NextHop),
			Metric:         row.Metric,
			IsBest:         ok && int(row.InterfaceIndex) == bestIdx,
		})
	}
	return routes
}

func queryBestRoute2IPv4() (int, uint32, bool) {
	var dest sockaddrInet
	dest.Family = afInet
	// Public unicast probe destination (1.1.1.1) — pure local route lookup, zero network traffic.
	dest.Data[2] = 1
	dest.Data[3] = 1
	dest.Data[4] = 1
	dest.Data[5] = 1

	var bestRow mibIPForwardRow2
	var bestSrc sockaddrInet
	// #nosec G103 -- Win32 GetBestRoute2 takes pointers to caller-allocated structs.
	r1, _, _ := procGetBestRoute2.Call(
		0,
		0,
		0,
		uintptr(unsafe.Pointer(&dest)),
		0,
		uintptr(unsafe.Pointer(&bestRow)),
		uintptr(unsafe.Pointer(&bestSrc)),
	)
	if r1 != 0 || bestRow.InterfaceIndex == 0 {
		return 0, 0, false
	}
	return int(bestRow.InterfaceIndex), bestRow.Metric, true
}

func parseSockaddrInetIP(sa sockaddrInet) string {
	switch sa.Family {
	case afInet:
		// SOCKADDR_IN: sin_port (2 bytes), sin_addr (4 bytes)
		return net.IPv4(sa.Data[2], sa.Data[3], sa.Data[4], sa.Data[5]).String()
	case afInet6:
		// SOCKADDR_IN6: sin6_port (2), sin6_flowinfo (4), sin6_addr (16)
		ip := make(net.IP, net.IPv6len)
		copy(ip, sa.Data[6:22])
		return ip.String()
	default:
		return ""
	}
}
