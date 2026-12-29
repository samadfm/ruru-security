//go:build !windows

// SPDX-License-Identifier: AGPL-3.0-only
package netaddr

import (
	"bufio"
	"net"
	"os"
	"strconv"
	"strings"
)

func discoverOS() ([]RawAdapter, []DefaultRoute) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, nil
	}
	nameToIndex := make(map[string]int, len(ifaces))
	adapters := make([]RawAdapter, 0, len(ifaces))
	for _, iface := range ifaces {
		nameToIndex[iface.Name] = iface.Index
		addrs, _ := iface.Addrs()
		ipList := make([]string, 0, len(addrs))
		for _, a := range addrs {
			ipList = append(ipList, a.String())
		}
		adapters = append(adapters, RawAdapter{
			Index:     iface.Index,
			Name:      iface.Name,
			MAC:       iface.HardwareAddr.String(),
			Up:        (iface.Flags & net.FlagUp) != 0,
			Loopback:  (iface.Flags & net.FlagLoopback) != 0,
			Addresses: ipList,
		})
	}
	routes := parseLinuxProcNetRoute(nameToIndex)
	return adapters, routes
}

func parseLinuxProcNetRoute(nameToIndex map[string]int) []DefaultRoute {
	f, err := os.Open("/proc/net/route")
	if err != nil {
		return nil
	}
	defer func() { _ = f.Close() }()

	var routes []DefaultRoute
	sc := bufio.NewScanner(f)
	first := true
	for sc.Scan() {
		if first {
			first = false
			continue
		}
		fields := strings.Fields(sc.Text())
		if len(fields) < 8 {
			continue
		}
		// Fields: Iface Destination Gateway Flags RefCnt Use Metric Mask ...
		if fields[1] != "00000000" || fields[7] != "00000000" {
			continue
		}
		idx := nameToIndex[fields[0]]
		if idx <= 0 {
			continue
		}
		metric, err := strconv.ParseUint(fields[6], 10, 32)
		if err != nil {
			metric = 0
		}
		routes = append(routes, DefaultRoute{
			InterfaceIndex: idx,
			Metric:         uint32(metric),
		})
	}
	return routes
}
