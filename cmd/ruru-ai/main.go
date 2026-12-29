// SPDX-License-Identifier: AGPL-3.0-only
// Command ruru-ai provides optional local AI explanations of redacted
// security alerts using a local Ollama instance on 127.0.0.1.
package main

import "fmt"

// Version identifies the ruru-ai build version.
const Version = "0.1.0-dev"

func main() {
	fmt.Printf("ruru-ai %s (Phase 0 skeleton)\n", Version)
}
