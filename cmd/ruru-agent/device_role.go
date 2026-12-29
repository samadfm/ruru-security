// SPDX-License-Identifier: AGPL-3.0-only
package main

import "strings"

// roleFromProductType maps the Windows ProductType registry value to the device
// role used by the signature policy. WinNT is a workstation, ServerNT a member
// server and LanmanNT a domain controller. Anything unknown is treated as a
// server so that the stricter rules apply (fail closed).
func roleFromProductType(productType string) (isServer, isCritical bool) {
	switch strings.ToLower(strings.TrimSpace(productType)) {
	case "winnt":
		return false, false
	case "lanmannt":
		return true, true
	default:
		return true, false
	}
}
