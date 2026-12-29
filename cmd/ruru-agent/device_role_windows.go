//go:build windows

// SPDX-License-Identifier: AGPL-3.0-only
package main

import "golang.org/x/sys/windows/registry"

// detectDeviceRole reads the Windows product type of this machine. If it cannot
// be read the device is treated as a server, which needs the stricter rules.
func detectDeviceRole() (isServer, isCritical bool) {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Control\ProductOptions`, registry.QUERY_VALUE)
	if err != nil {
		return true, false
	}
	defer k.Close()
	v, _, err := k.GetStringValue("ProductType")
	if err != nil {
		return true, false
	}
	return roleFromProductType(v)
}
