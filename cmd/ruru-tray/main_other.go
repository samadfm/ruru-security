//go:build !windows

// SPDX-License-Identifier: AGPL-3.0-only
package main

import (
	"fmt"
	"os"
)

func main() {
	fmt.Fprintln(os.Stderr, "ruru-tray is supported on Windows only")
	os.Exit(1)
}
