// SPDX-License-Identifier: AGPL-3.0-only
package ipc

import (
	"net/netip"
	"regexp"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

var (
	reUUID   = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	reSHA256 = regexp.MustCompile(`^[0-9a-f]{64}$`)
	reCursor = regexp.MustCompile(`^[A-Za-z0-9_-]{1,128}$`)
	reDrive  = regexp.MustCompile(`^[A-Za-z]:\\`)
)

// MaxPathLen is the longest path argument accepted (docs/IPC.md section 5).
const MaxPathLen = 1024

// IsUUID reports whether s is a canonical lower case UUID string.
func IsUUID(s string) bool { return reUUID.MatchString(s) }

// IsSHA256 reports whether s is a lower case hex SHA-256 digest.
func IsSHA256(s string) bool { return reSHA256.MatchString(s) }

// IsCursor reports whether s is a valid opaque pagination cursor.
func IsCursor(s string) bool { return reCursor.MatchString(s) }

// IsCleanText reports whether s is valid UTF-8, within maxBytes, and free of
// control characters. Used for free text such as notes and reasons.
func IsCleanText(s string, minBytes, maxBytes int) bool {
	if len(s) < minBytes || len(s) > maxBytes || !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		// Cf covers invisible format characters such as BiDi overrides
		// (U+202E) that can disguise text shown to admins.
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || r == utf8.RuneError {
			return false
		}
	}
	return true
}

// ParseTime parses an RFC 3339 timestamp.
func ParseTime(s string) (time.Time, bool) {
	t, err := time.Parse(time.RFC3339Nano, s)
	return t, err == nil
}

// ParseBlockableIP parses an IP address that may be blocked by the firewall.
// Unspecified, loopback, multicast, limited broadcast and zoned addresses
// are refused, because blocking them would break the console or DHCP, or is
// meaningless. IPv4 mapped IPv6 forms are unmapped before checking.
func ParseBlockableIP(s string) (netip.Addr, bool) {
	if len(s) > 45 {
		return netip.Addr{}, false
	}
	a, err := netip.ParseAddr(s)
	if err != nil || a.Zone() != "" {
		return netip.Addr{}, false
	}
	// Unmap first: ::ffff:127.0.0.1 is loopback only after unmapping.
	a = a.Unmap()
	if a.IsUnspecified() || a.IsLoopback() || a.IsMulticast() ||
		a == netip.AddrFrom4([4]byte{255, 255, 255, 255}) {
		return netip.Addr{}, false
	}
	return a, true
}

var reservedNames = map[string]bool{
	"con": true, "prn": true, "aux": true, "nul": true,
	"conin$": true, "conout$": true,
}

func isReservedDeviceName(component string) bool {
	base := strings.ToLower(component)
	if i := strings.IndexByte(base, '.'); i >= 0 {
		base = base[:i]
	}
	base = strings.TrimRight(base, " ")
	if reservedNames[base] {
		return true
	}
	if len(base) == 4 && (strings.HasPrefix(base, "com") || strings.HasPrefix(base, "lpt")) {
		c := base[3]
		return c >= '0' && c <= '9'
	}
	// COM and LPT followed by superscript 1, 2 or 3 are also reserved.
	for _, p := range []string{"com", "lpt"} {
		for _, sup := range []string{"¹", "²", "³"} {
			if base == p+sup {
				return true
			}
		}
	}
	return false
}

// ValidatePathSyntax applies the raw input checks from docs/IPC.md
// section 5. It does not touch the file system; the handle based checks
// (final path comparison, reparse points, protected roots) run in the
// Windows specific guard code after this passes.
func ValidatePathSyntax(p string) bool {
	if len(p) == 0 || len(p) > MaxPathLen || !utf8.ValidString(p) {
		return false
	}
	if !reDrive.MatchString(p) {
		return false
	}
	for _, r := range p {
		if r < 0x20 || r == 0x7f || unicode.IsControl(r) {
			return false
		}
		switch r {
		case '/', '<', '>', '"', '|', '?', '*':
			return false
		}
	}
	// Any colon after the drive letter means an alternate data stream.
	if strings.IndexByte(p[2:], ':') >= 0 {
		return false
	}
	rest := p[3:]
	if rest == "" {
		return false // a bare drive root is never a valid target
	}
	for _, c := range strings.Split(rest, `\`) {
		if c == "" || c == "." || c == ".." {
			return false
		}
		if strings.HasSuffix(c, " ") || strings.HasSuffix(c, ".") {
			return false
		}
		if isReservedDeviceName(c) {
			return false
		}
	}
	return true
}

// ValidateScanPathSyntax validates a path for Tier 1 defender.scan_custom:
// accepts a local drive root (for example C:\ or E:\) or any valid local file/folder
// path passing ValidatePathSyntax. Rejects UNC, \\?\, \\.\, .., ADS, reserved names,
// trailing dots/spaces, control chars, and paths over 1024 bytes.
func ValidateScanPathSyntax(p string) bool {
	if len(p) == 3 && reDrive.MatchString(p) {
		return true
	}
	return ValidatePathSyntax(p)
}
