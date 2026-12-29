//go:build !windows

// SPDX-License-Identifier: AGPL-3.0-only
package main

import (
	"fmt"
	"os"
)

func main() {
	fmt.Fprintln(os.Stderr, "ruru-setup is only supported on Windows.")
	os.Exit(1)
}
