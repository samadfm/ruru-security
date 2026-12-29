// SPDX-License-Identifier: AGPL-3.0-only
package inventory

import (
	"fmt"
	"testing"
	"testing/fstest"
)

func TestCollectLinuxSoftware(t *testing.T) {
	fixture := "Package: alpha\nStatus: install ok installed\nVersion: 1:2.0-3\nArchitecture: amd64\n\n" +
		"Package: half\nStatus: deinstall ok config-files\nVersion: 4\nArchitecture: all\n\n" +
		"Package: beta\nStatus: install ok installed\nVersion: 5\nArchitecture: arm64\n"
	got := collectLinuxSoftware(fstest.MapFS{"var/lib/dpkg/status": &fstest.MapFile{Data: []byte(fixture)}})
	if len(got) != 2 {
		t.Fatalf("got %d packages, want 2: %+v", len(got), got)
	}
	if got[0].Name != "alpha" || got[0].Version != "1:2.0-3" || got[0].Architecture != "amd64" {
		t.Fatalf("unexpected first package: %+v", got[0])
	}
	if got[1].Name != "beta" || got[1].Architecture != "arm64" {
		t.Fatalf("unexpected second package: %+v", got[1])
	}
}

func TestCollectLinuxSoftwareCapsAtMax(t *testing.T) {
	data := make([]byte, 0, 400000)
	for i := 0; i < MaxSoftwareItems+1; i++ {
		data = append(data, []byte(fmt.Sprintf("Package: p%04d\nStatus: install ok installed\nVersion: 1\nArchitecture: all\n\n", i))...)
	}
	got := collectLinuxSoftware(fstest.MapFS{"var/lib/dpkg/status": &fstest.MapFile{Data: data}})
	if len(got) != MaxSoftwareItems {
		t.Fatalf("got %d packages, want cap %d", len(got), MaxSoftwareItems)
	}
}

func TestCollectLinuxSoftwareMissingStatus(t *testing.T) {
	if got := collectLinuxSoftware(fstest.MapFS{}); len(got) != 0 {
		t.Fatalf("got packages from missing status file: %+v", got)
	}
}
