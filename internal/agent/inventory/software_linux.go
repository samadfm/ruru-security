// SPDX-License-Identifier: AGPL-3.0-only
package inventory

import (
	"bufio"
	"io/fs"
	"strings"
)

func collectLinuxSoftware(fsys fs.FS) []SoftwareItem {
	f, err := fsys.Open("var/lib/dpkg/status")
	if err != nil {
		return nil
	}
	defer f.Close()
	s := bufio.NewScanner(f)
	s.Buffer(make([]byte, 64<<10), 1<<20)
	items := make([]SoftwareItem, 0)
	fields := make(map[string]string, 4)
	flush := func() {
		if fields["Status"] == "install ok installed" && fields["Package"] != "" && fields["Version"] != "" && len(items) < MaxSoftwareItems {
			items = append(items, SoftwareItem{Name: fields["Package"], Version: fields["Version"], Architecture: fields["Architecture"]})
		}
		clear(fields)
	}
	for s.Scan() {
		line := s.Text()
		if line == "" {
			flush()
			if len(items) >= MaxSoftwareItems {
				break
			}
			continue
		}
		if strings.HasPrefix(line, " ") || strings.HasPrefix(line, "\t") {
			continue
		}
		if key, value, ok := strings.Cut(line, ":"); ok {
			fields[key] = strings.TrimSpace(value)
		}
	}
	if len(items) < MaxSoftwareItems {
		flush()
	}
	if err := s.Err(); err != nil {
		return items
	}
	sortSoftware(items)
	return items
}
