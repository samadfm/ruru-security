// SPDX-License-Identifier: AGPL-3.0-only
//go:build uitest
// +build uitest

package main

import "testing"

func TestGetConsoleRoutesIncludesHomeAndPublicSignup(t *testing.T) {
	routes := getConsoleRoutes()
	var foundHome, foundSignup bool
	for _, rt := range routes {
		switch rt.Path {
		case "/home":
			foundHome = true
			if !rt.RequiresAuth {
				t.Errorf("/home route must have RequiresAuth=true")
			}
		case "/signup":
			foundSignup = true
			if rt.RequiresAuth {
				t.Errorf("/signup route must have RequiresAuth=false")
			}
		}
	}
	if !foundHome {
		t.Errorf("getConsoleRoutes() is missing /home")
	}
	if !foundSignup {
		t.Errorf("getConsoleRoutes() is missing /signup")
	}
}
