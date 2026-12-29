// SPDX-License-Identifier: AGPL-3.0-only
// Command ruru-ui-bridge serves the local Ruru console over loopback HTTP
// and translates user requests into typed IPC calls to ruru-core.
package main

import "fmt"

// Version identifies the ruru-ui-bridge build version.
const Version = "0.1.0-dev"

func main() {
	fmt.Printf("ruru-ui-bridge %s (Phase 0 skeleton)\n", Version)
}
