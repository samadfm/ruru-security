// SPDX-License-Identifier: AGPL-3.0-only
package posture

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"path"
	"sort"
	"strconv"
	"strings"
)

func linuxBoolFile(fsys fs.FS, name string) (bool, error) {
	_, err := fs.Stat(fsys, name)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return false, nil
		}
		return false, err
	}
	return true, nil
}

func linuxUnattended(fsys fs.FS) (bool, error) {
	if b, err := fs.ReadFile(fsys, "etc/apt/apt.conf.d/20auto-upgrades"); err == nil {
		for _, line := range strings.Split(string(b), "\n") {
			line = strings.TrimSpace(strings.SplitN(line, "//", 2)[0])
			if strings.Contains(line, "Unattended-Upgrade") && strings.HasSuffix(line, "\"1\";") {
				return true, nil
			}
		}
	}
	if b, err := fs.ReadFile(fsys, "etc/dnf/automatic.conf"); err == nil {
		for _, line := range strings.Split(string(b), "\n") {
			key, value, ok := strings.Cut(strings.TrimSpace(strings.SplitN(line, "#", 2)[0]), "=")
			if ok && strings.TrimSpace(key) == "apply_updates" && strings.EqualFold(strings.TrimSpace(value), "yes") {
				return true, nil
			}
		}
	}
	return false, nil
}

func linuxSSHValue(fsys fs.FS, key, fallback string) (string, error) {
	return linuxSSHValueAt(fsys, "etc/ssh", key, fallback)
}

const (
	linuxSSHMaxFiles = 64
	linuxSSHMaxBytes = 1 << 20
	linuxSSHMaxDepth = 4
)

func linuxSSHValueAt(fsys fs.FS, root, key, fallback string) (string, error) {
	root = path.Clean(root)
	if root == "." || root == ".." || strings.HasPrefix(root, "../") || strings.HasPrefix(root, "/") {
		return "", fmt.Errorf("invalid ssh config root %q", root)
	}
	filesRead := 0
	var found string
	var readFile func(string, int) error
	readFile = func(name string, depth int) error {
		if filesRead >= linuxSSHMaxFiles {
			return nil
		}
		filesRead++
		f, err := fsys.Open(name)
		if err != nil {
			return err
		}
		defer f.Close()
		b, err := io.ReadAll(io.LimitReader(f, linuxSSHMaxBytes+1))
		if err != nil {
			return err
		}
		if len(b) > linuxSSHMaxBytes {
			return fmt.Errorf("ssh config %q exceeds %d bytes", name, linuxSSHMaxBytes)
		}
		for _, line := range strings.Split(string(b), "\n") {
			fields := strings.Fields(strings.SplitN(line, "#", 2)[0])
			if len(fields) == 0 {
				continue
			}
			if strings.EqualFold(fields[0], "match") {
				break
			}
			if strings.EqualFold(fields[0], "include") {
				if depth >= linuxSSHMaxDepth {
					continue
				}
				for _, include := range fields[1:] {
					pattern := include
					if strings.HasPrefix(pattern, "/") {
						pattern = strings.TrimLeft(pattern, "/")
					} else {
						pattern = path.Join(root, pattern)
					}
					if !fs.ValidPath(pattern) {
						continue
					}
					matches, err := fs.Glob(fsys, pattern)
					if err != nil {
						continue
					}
					for _, match := range matches {
						if filesRead >= linuxSSHMaxFiles {
							break
						}
						if err := readFile(match, depth+1); err != nil && !errors.Is(err, fs.ErrNotExist) {
							return err
						}
						if found != "" {
							return nil
						}
					}
				}
				continue
			}
			if found == "" && len(fields) >= 2 && strings.EqualFold(fields[0], key) {
				found = strings.ToLower(fields[1])
				return nil
			}
		}
		return nil
	}
	if err := readFile(path.Join(root, "sshd_config"), 0); err != nil {
		return "", err
	}
	if found != "" {
		return found, nil
	}
	return fallback, nil
}

func linuxFirewallActive(fsys fs.FS, states []string) bool {
	for _, state := range states {
		if state == "active" {
			return true
		}
	}
	if b, err := fs.ReadFile(fsys, "etc/ufw/ufw.conf"); err == nil {
		for _, line := range strings.Split(string(b), "\n") {
			key, value, ok := strings.Cut(strings.TrimSpace(line), "=")
			if ok && key == "ENABLED" && strings.EqualFold(strings.TrimSpace(value), "yes") {
				return true
			}
		}
	}
	return false
}

func linuxPrivilegedUsers(fsys fs.FS) ([]string, error) {
	b, err := fs.ReadFile(fsys, "etc/group")
	if err != nil {
		return nil, err
	}
	users := map[string]struct{}{}
	groupIDs := map[string]struct{}{}
	for _, line := range strings.Split(string(b), "\n") {
		fields := strings.Split(line, ":")
		if len(fields) != 4 || (fields[0] != "sudo" && fields[0] != "wheel") {
			continue
		}
		groupIDs[fields[2]] = struct{}{}
		for _, user := range strings.Split(fields[3], ",") {
			if user = strings.TrimSpace(user); user != "" {
				users[user] = struct{}{}
			}
		}
	}
	if b, err := fs.ReadFile(fsys, "etc/passwd"); err == nil {
		for _, line := range strings.Split(string(b), "\n") {
			fields := strings.Split(line, ":")
			if len(fields) == 7 {
				if _, ok := groupIDs[fields[3]]; ok {
					users[fields[0]] = struct{}{}
				}
			}
		}
	}
	result := make([]string, 0, len(users))
	for user := range users {
		result = append(result, user)
	}
	sort.Strings(result)
	return result, nil
}

// maxAptIndexBytes skips unusually large index files so a posture check can
// never push the agent past its memory budget.
const maxAptIndexBytes = 200 << 20

// eachAptRecord streams a Debian control file and calls fn for every
// paragraph, so large Packages indexes are never loaded whole into memory.
func eachAptRecord(fsys fs.FS, name string, fn func(record string)) error {
	f, err := fsys.Open(name)
	if err != nil {
		return err
	}
	defer f.Close()
	if info, statErr := f.Stat(); statErr == nil && info.Size() > maxAptIndexBytes {
		return fmt.Errorf("%s is larger than %d bytes", name, maxAptIndexBytes)
	}
	s := bufio.NewScanner(f)
	s.Buffer(make([]byte, 64<<10), 1<<20)
	var b strings.Builder
	flush := func() {
		if b.Len() > 0 {
			fn(b.String())
			b.Reset()
		}
	}
	for s.Scan() {
		line := s.Text()
		if line == "" {
			flush()
			continue
		}
		b.WriteString(line)
		b.WriteByte('\n')
	}
	flush()
	return s.Err()
}

func linuxAptSecurityCount(fsys fs.FS) (int, error) {
	entries, err := fs.ReadDir(fsys, "var/lib/apt/lists")
	if err != nil {
		return 0, err
	}
	installed := map[string]string{}
	_ = eachAptRecord(fsys, "var/lib/dpkg/status", func(record string) {
		if !strings.Contains(record, "Status: install ok installed") {
			return
		}
		if name, version, ok := aptPackage(record); ok {
			installed[name] = version
		}
	})
	seen := map[string]struct{}{}
	for _, entry := range entries {
		if entry.IsDir() || !strings.Contains(entry.Name(), "-security_") || !strings.HasSuffix(entry.Name(), "_Packages") {
			continue
		}
		_ = eachAptRecord(fsys, "var/lib/apt/lists/"+entry.Name(), func(record string) {
			name, version, ok := aptPackage(record)
			if !ok || installed[name] == "" || version == installed[name] || !debianVersionNewer(version, installed[name]) {
				return
			}
			seen[name] = struct{}{}
		})
	}
	return len(seen), nil
}
func aptPackage(record string) (string, string, bool) {
	name, version := "", ""
	s := bufio.NewScanner(strings.NewReader(record))
	for s.Scan() {
		key, value, ok := strings.Cut(s.Text(), ":")
		if !ok {
			continue
		}
		switch key {
		case "Package":
			name = strings.TrimSpace(value)
		case "Version":
			version = strings.TrimSpace(value)
		}
	}
	return name, version, name != "" && version != ""
}

func debianVersionNewer(candidate, current string) bool {
	return compareDebianVersions(candidate, current) > 0
}

func compareDebianVersions(a, b string) int {
	epochA, restA := debianEpoch(a)
	epochB, restB := debianEpoch(b)
	if epochA != epochB {
		if epochA > epochB {
			return 1
		}
		return -1
	}
	upA, revA := debianRevision(restA)
	upB, revB := debianRevision(restB)
	if n := compareDebianPart(upA, upB); n != 0 {
		return n
	}
	return compareDebianPart(revA, revB)
}

func debianEpoch(v string) (uint64, string) {
	left, right, ok := strings.Cut(v, ":")
	if !ok {
		return 0, v
	}
	n, err := strconv.ParseUint(left, 10, 64)
	if err != nil {
		return 0, v
	}
	return n, right
}

func debianRevision(v string) (string, string) {
	upstream, revision, ok := strings.Cut(v, "-")
	if !ok {
		return v, "0"
	}
	return upstream, revision
}

func compareDebianPart(a, b string) int {
	for len(a) > 0 || len(b) > 0 {
		for (len(a) > 0 && !isDigit(a[0])) || (len(b) > 0 && !isDigit(b[0])) {
			ca, cb := 0, 0
			if len(a) > 0 && !isDigit(a[0]) {
				ca = debianOrder(a[0])
				a = a[1:]
			}
			if len(b) > 0 && !isDigit(b[0]) {
				cb = debianOrder(b[0])
				b = b[1:]
			}
			if ca != cb {
				if ca < cb {
					return -1
				}
				return 1
			}
		}
		for len(a) > 0 && a[0] == '0' {
			a = a[1:]
		}
		for len(b) > 0 && b[0] == '0' {
			b = b[1:]
		}
		i, j := 0, 0
		for i < len(a) && isDigit(a[i]) {
			i++
		}
		for j < len(b) && isDigit(b[j]) {
			j++
		}
		if i != j {
			if i < j {
				return -1
			}
			return 1
		}
		if n := strings.Compare(a[:i], b[:j]); n != 0 {
			return n
		}
		a, b = a[i:], b[j:]
	}
	return 0
}

func isDigit(b byte) bool { return b >= '0' && b <= '9' }
func debianOrder(b byte) int {
	if b == '~' {
		return -1
	}
	if b == 0 {
		return 0
	}
	if b >= 'A' && b <= 'Z' {
		return int(b)
	}
	if b >= 'a' && b <= 'z' {
		return int(b)
	}
	return int(b) + 256
}

type linuxProbeReader struct {
	fsys   fs.FS
	active func() ([]string, error)
}

func (r linuxProbeReader) Read(probe Probe) (any, error) {
	if probe.Type != ProbeBuiltin {
		return nil, errLinuxProbeUnsupported
	}
	switch probe.Name {
	case "linux_pending_security_updates":
		return linuxAptSecurityCount(r.fsys)
	case "linux_unattended_upgrades":
		return linuxUnattended(r.fsys)
	case "linux_firewall_active":
		states, err := r.active()
		if err != nil {
			return false, err
		}
		return linuxFirewallActive(r.fsys, states), nil
	case "linux_ssh_permit_root_login":
		return linuxSSHValue(r.fsys, "PermitRootLogin", "prohibit-password")
	case "linux_ssh_password_authentication":
		return linuxSSHValue(r.fsys, "PasswordAuthentication", "yes")
	case "linux_reboot_required":
		return linuxBoolFile(r.fsys, "run/reboot-required")
	case "linux_privileged_users":
		return linuxPrivilegedUsers(r.fsys)
	default:
		return nil, errLinuxProbeUnsupported
	}
}

func (linuxProbeReader) CheckRequirement(string) (bool, error) {
	return false, errLinuxProbeUnsupported
}

var errLinuxProbeUnsupported = errors.New("linux probe is unavailable on this platform")
