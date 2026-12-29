// SPDX-License-Identifier: AGPL-3.0-only
package main

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

const crockfordAlphabet = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"

// SetupConfig holds the bootstrapper parameters needed to connect to the Ruru
// server over pinned TLS 1.3 and redeem a B-045 install short code.
type SetupConfig struct {
	ServerHostPort string
	CAPin          [32]byte
	Code           string
}

type sidecarConfigJSON struct {
	Server      string `json:"server"`
	CAPinSHA256 string `json:"ca_pin_sha256"`
	Code        string `json:"code"`
}

var reBrowserCopySuffix = regexp.MustCompile(`\s*\(\d+\)$`)

// ParseFilenameConfig extracts (host:port, 32-byte CA pin, 12-char short code)
// from a filename shaped like `RuruSetup_<host-port>_<ca-pin-b64url>_<code>.exe`,
// stripping browser duplicate suffixes such as ` (1)`.
func ParseFilenameConfig(path string) (SetupConfig, error) {
	base := filepath.Base(strings.TrimSpace(path))
	lower := strings.ToLower(base)
	if strings.HasSuffix(lower, ".exe") {
		base = base[:len(base)-4]
	}
	base = strings.TrimSpace(reBrowserCopySuffix.ReplaceAllString(base, ""))
	if !strings.HasPrefix(base, "RuruSetup_") {
		return SetupConfig{}, errors.New("filename does not start with RuruSetup_")
	}
	rest := strings.TrimPrefix(base, "RuruSetup_")
	// Format: <host-port>_<43-char-b64url-pin>_<12-char-code>
	// Parse from the right because base64url pins may contain '_'.
	if len(rest) < 12+1+43+1+3 {
		return SetupConfig{}, errors.New("filename is too short to contain host, pin, and code")
	}
	codePart := rest[len(rest)-12:]
	if rest[len(rest)-13] != '_' {
		return SetupConfig{}, errors.New("missing separator before short code")
	}
	beforeCode := rest[:len(rest)-13]
	if len(beforeCode) < 43+1+3 {
		return SetupConfig{}, errors.New("filename is too short to contain host and pin")
	}
	pinPart := beforeCode[len(beforeCode)-43:]
	if beforeCode[len(beforeCode)-44] != '_' {
		return SetupConfig{}, errors.New("missing separator before CA pin")
	}
	hostPortEncoded := beforeCode[:len(beforeCode)-44]

	hostPort, err := decodeFilenameHostPort(hostPortEncoded)
	if err != nil {
		return SetupConfig{}, err
	}
	pin, err := parseCAPin(pinPart)
	if err != nil {
		return SetupConfig{}, err
	}
	code, ok := normalizeShortCode(codePart)
	if !ok {
		return SetupConfig{}, errors.New("invalid 12-character Crockford Base32 short code in filename")
	}
	return SetupConfig{
		ServerHostPort: hostPort,
		CAPin:          pin,
		Code:           code,
	}, nil
}

func decodeFilenameHostPort(encoded string) (string, error) {
	s := strings.TrimSpace(encoded)
	if s == "" {
		return "", errors.New("empty server host in filename")
	}
	idx := strings.LastIndexByte(s, '-')
	if idx <= 0 || idx == len(s)-1 {
		return "", fmt.Errorf("invalid host-port %q in filename", s)
	}
	host := s[:idx]
	portStr := s[idx+1:]
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return "", fmt.Errorf("invalid port %q in filename", portStr)
	}
	if strings.ContainsAny(host, "/\\@? ") {
		return "", fmt.Errorf("unsafe host %q in filename", host)
	}
	return host + ":" + portStr, nil
}

func normalizeServerHostPort(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", errors.New("empty server address")
	}
	if !strings.Contains(s, "://") {
		s = "https://" + s
	}
	u, err := url.Parse(s)
	if err != nil || u.Host == "" {
		return "", fmt.Errorf("invalid server address %q", raw)
	}
	if u.Scheme != "https" {
		return "", fmt.Errorf("server address must use https: %q", raw)
	}
	if u.Port() == "" {
		return u.Hostname() + ":8443", nil
	}
	return u.Host, nil
}

func parseCAPin(raw string) ([32]byte, error) {
	var out [32]byte
	s := strings.TrimSpace(raw)
	if len(s) == 64 {
		b, err := hex.DecodeString(s)
		if err != nil || len(b) != 32 {
			return out, errors.New("invalid hex CA pin")
		}
		copy(out[:], b)
		return out, nil
	}
	if len(s) == 43 {
		b, err := base64.RawURLEncoding.DecodeString(s)
		if err != nil || len(b) != 32 {
			return out, errors.New("invalid base64url CA pin")
		}
		copy(out[:], b)
		return out, nil
	}
	return out, errors.New("CA pin must be 64-char hex or 43-char base64url SHA-256")
}

func normalizeShortCode(raw string) (string, bool) {
	var b strings.Builder
	b.Grow(12)
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if c == '-' || c == ' ' || c == '\t' || c == '\r' || c == '\n' {
			continue
		}
		if c >= 'a' && c <= 'z' {
			c -= 'a' - 'A'
		}
		switch c {
		case 'O':
			c = '0'
		case 'I', 'L':
			c = '1'
		}
		if strings.IndexByte(crockfordAlphabet, c) < 0 {
			return "", false
		}
		b.WriteByte(c)
		if b.Len() > 12 {
			return "", false
		}
	}
	if b.Len() != 12 {
		return "", false
	}
	return b.String(), true
}

// LoadSidecarConfig reads ruru-setup.json next to exePath if present.
func LoadSidecarConfig(exePath string) (SetupConfig, bool, error) {
	sidecarPath := filepath.Join(filepath.Dir(exePath), "ruru-setup.json")
	// #nosec G304 -- fixed sidecar filename next to the setup executable.
	raw, err := os.ReadFile(sidecarPath)
	if err != nil {
		if os.IsNotExist(err) {
			return SetupConfig{}, false, nil
		}
		return SetupConfig{}, false, err
	}
	var sc sidecarConfigJSON
	if err := json.Unmarshal(raw, &sc); err != nil {
		return SetupConfig{}, true, fmt.Errorf("parse ruru-setup.json: %w", err)
	}
	hostPort, err := normalizeServerHostPort(sc.Server)
	if err != nil {
		return SetupConfig{}, true, err
	}
	pin, err := parseCAPin(sc.CAPinSHA256)
	if err != nil {
		return SetupConfig{}, true, err
	}
	code, ok := normalizeShortCode(sc.Code)
	if !ok {
		return SetupConfig{}, true, errors.New("invalid short code in ruru-setup.json")
	}
	return SetupConfig{
		ServerHostPort: hostPort,
		CAPin:          pin,
		Code:           code,
	}, true, nil
}

// ResolveConfig resolves bootstrapper settings from (1) CLI flags, (2) adjacent
// ruru-setup.json sidecar, or (3) the executable filename.
func ResolveConfig(exePath, flagServer, flagCAPin, flagCode string) (SetupConfig, error) {
	if flagServer != "" || flagCAPin != "" || flagCode != "" {
		hostPort, err := normalizeServerHostPort(flagServer)
		if err != nil {
			return SetupConfig{}, err
		}
		pin, err := parseCAPin(flagCAPin)
		if err != nil {
			return SetupConfig{}, err
		}
		code, ok := normalizeShortCode(flagCode)
		if !ok {
			return SetupConfig{}, errors.New("invalid --code (must be 12-character Crockford Base32)")
		}
		return SetupConfig{ServerHostPort: hostPort, CAPin: pin, Code: code}, nil
	}
	if cfg, ok, err := LoadSidecarConfig(exePath); err != nil {
		return SetupConfig{}, err
	} else if ok {
		return cfg, nil
	}
	return ParseFilenameConfig(exePath)
}
