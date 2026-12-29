// SPDX-License-Identifier: AGPL-3.0-only
package main

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"

	"github.com/ruru-security/ruru/internal/release"
	"github.com/ruru-security/ruru/internal/server/agentapi"
	serverapi "github.com/ruru-security/ruru/internal/server/api"
)

// ADR-030 default service constants and network port separation.
const (
	ServiceName        = "RuruServer"
	ServiceDisplayName = "Ruru Security Management Server"
	ServiceDescription = "Self hosted Ruru SMB security server (agent gateway on 8443, LAN console on 9443)."

	DefaultAgentAddr      = ":8443"
	DefaultConsoleAddr    = "127.0.0.1:9443"
	DefaultLANConsoleAddr = "0.0.0.0:9443"

	ConsoleModeLocalhost = "localhost"
	ConsoleModeLAN       = "lan"
)

// Config holds runtime settings for ruru-server.
type Config struct {
	AgentAddr       string
	ConsoleAddr     string
	ConsoleMode     string // "localhost" (default) or "lan" (B-012)
	InstallMode     string // "single_company" (default) or "provider" (ADR-048)
	ConsoleHostname string // Optional FQDN or machine hostname for LAN mode WebAuthn RP ID & TLS SAN
	ConsoleDir      string
	DataDir         string
	ReleaseDir      string
	DatabaseURL     string
	MasterKeyFile   string
	TLSHosts        []string
	TrustedProxies  []netip.Prefix // Optional CIDR list for X-Forwarded-For extraction (A1, default empty)
	// PlainHTTPForTests disables TLS strictly in loopback unit tests.
	PlainHTTPForTests bool
	// AllowInMemoryForTests permits MemStore strictly in unit tests.
	// Production startups MUST configure PostgreSQL (RURU_DATABASE_DSN).
	AllowInMemoryForTests bool
	// ReleaseKeysForTests overrides DefaultPinnedKeys strictly in tests (B-047 4d5).
	ReleaseKeysForTests *release.KeySet
}

// LoadConfig reads ruru-server configuration from server.env (when present) and
// environment variables with safe ADR-030 defaults (agent on :8443, console on
// 127.0.0.1:9443).
func LoadConfig(getenv func(string) string) (Config, error) {
	if getenv == nil {
		dataDir := strings.TrimSpace(os.Getenv("RURU_DATA_DIR"))
		if dataDir == "" {
			dataDir = defaultServerDataDir()
		}
		loadEnvFileIfPresent(filepath.Join(dataDir, "server.env"))
		getenv = os.Getenv
	}
	dbDSN := strings.TrimSpace(getenv("RURU_DATABASE_DSN"))
	if dbDSN == "" {
		dbDSN = strings.TrimSpace(getenv("RURU_DATABASE_URL"))
	}
	cfg := Config{
		AgentAddr:       strings.TrimSpace(getenv("RURU_AGENT_ADDR")),
		ConsoleAddr:     strings.TrimSpace(getenv("RURU_CONSOLE_ADDR")),
		ConsoleMode:     strings.ToLower(strings.TrimSpace(getenv("RURU_CONSOLE_MODE"))),
		InstallMode:     strings.ToLower(strings.TrimSpace(getenv("RURU_INSTALL_MODE"))),
		ConsoleHostname: strings.ToLower(strings.TrimSpace(getenv("RURU_CONSOLE_HOSTNAME"))),
		ConsoleDir:      strings.TrimSpace(getenv("RURU_CONSOLE_DIR")),
		DataDir:         strings.TrimSpace(getenv("RURU_DATA_DIR")),
		ReleaseDir:      strings.TrimSpace(getenv("RURU_RELEASE_DIR")),
		DatabaseURL:     dbDSN,
		MasterKeyFile:   strings.TrimSpace(getenv("RURU_MASTER_KEY_FILE")),
	}
	if rawHosts := strings.TrimSpace(getenv("RURU_TLS_HOSTS")); rawHosts != "" {
		for _, part := range strings.Split(rawHosts, ",") {
			if h := strings.TrimSpace(part); h != "" {
				cfg.TLSHosts = append(cfg.TLSHosts, h)
			}
		}
	}
	if rawProxies := strings.TrimSpace(getenv("RURU_TRUSTED_PROXIES")); rawProxies != "" {
		proxies, err := agentapi.ParseTrustedProxies(rawProxies)
		if err != nil {
			return Config{}, fmt.Errorf("invalid RURU_TRUSTED_PROXIES: %w", err)
		}
		cfg.TrustedProxies = proxies
	}
	if cfg.AgentAddr == "" {
		cfg.AgentAddr = DefaultAgentAddr
	}
	if cfg.ConsoleMode == "" {
		if isLANBindAddr(cfg.ConsoleAddr) {
			cfg.ConsoleMode = ConsoleModeLAN
		} else {
			cfg.ConsoleMode = ConsoleModeLocalhost
		}
	}
	if cfg.InstallMode == "" {
		cfg.InstallMode = serverapi.InstallModeSingleCompany
	}
	if cfg.ConsoleAddr == "" {
		if cfg.ConsoleMode == ConsoleModeLAN {
			cfg.ConsoleAddr = DefaultLANConsoleAddr
		} else {
			cfg.ConsoleAddr = DefaultConsoleAddr
		}
	}
	if cfg.ConsoleHostname != "" {
		hasHost := false
		for _, h := range cfg.TLSHosts {
			if strings.EqualFold(h, cfg.ConsoleHostname) {
				hasHost = true
				break
			}
		}
		if !hasHost {
			cfg.TLSHosts = append(cfg.TLSHosts, cfg.ConsoleHostname)
		}
	}
	if cfg.DataDir == "" {
		cfg.DataDir = defaultServerDataDir()
	}
	if cfg.ConsoleDir == "" {
		cfg.ConsoleDir = filepath.Join(cfg.DataDir, "console")
	}
	if err := cfg.Validate(); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

// EffectiveConsoleMode returns "lan" or "localhost" based on ConsoleMode and ConsoleAddr.
func (c Config) EffectiveConsoleMode() string {
	switch strings.ToLower(strings.TrimSpace(c.ConsoleMode)) {
	case ConsoleModeLAN:
		return ConsoleModeLAN
	case ConsoleModeLocalhost:
		return ConsoleModeLocalhost
	default:
		if isLANBindAddr(c.ConsoleAddr) {
			return ConsoleModeLAN
		}
		return ConsoleModeLocalhost
	}
}

func isLANBindAddr(addr string) bool {
	if strings.TrimSpace(addr) == "" {
		return false
	}
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	if host == "" || host == "0.0.0.0" || host == "::" {
		return true
	}
	if ip := net.ParseIP(host); ip != nil {
		return !ip.IsLoopback()
	}
	return !strings.EqualFold(host, "localhost")
}

// Validate enforces ADR-030 port separation between the agent listener (8443)
// and the console listener (9443), and validates B-012 LAN console settings.
func (c Config) Validate() error {
	_, agentPort, err := net.SplitHostPort(c.AgentAddr)
	if err != nil || agentPort == "" {
		return fmt.Errorf("invalid RURU_AGENT_ADDR %q", c.AgentAddr)
	}
	_, consolePort, err := net.SplitHostPort(c.ConsoleAddr)
	if err != nil || consolePort == "" {
		return fmt.Errorf("invalid RURU_CONSOLE_ADDR %q", c.ConsoleAddr)
	}
	if agentPort != "0" && agentPort == consolePort {
		return errors.New("RURU_AGENT_ADDR and RURU_CONSOLE_ADDR must use different ports (ADR-030)")
	}
	mode := strings.ToLower(strings.TrimSpace(c.ConsoleMode))
	if mode != "" && mode != ConsoleModeLocalhost && mode != ConsoleModeLAN {
		return fmt.Errorf("invalid RURU_CONSOLE_MODE %q (want %q or %q)", c.ConsoleMode, ConsoleModeLocalhost, ConsoleModeLAN)
	}
	if _, err := serverapi.ParseInstallMode(c.InstallMode); err != nil {
		return err
	}
	if hn := strings.TrimSpace(c.ConsoleHostname); hn != "" {
		if !isValidConsoleHostname(hn) {
			return fmt.Errorf("invalid RURU_CONSOLE_HOSTNAME %q (must be a DNS hostname or FQDN, never an IP address)", c.ConsoleHostname)
		}
	}
	if err := validateTrustedProxies(c.TrustedProxies); err != nil {
		return err
	}
	return nil
}

// validateTrustedProxies enforces B-052 R2.5: refuses wide/public CIDR ranges
// such as 0.0.0.0/0 or ::/0 in RURU_TRUSTED_PROXIES so untrusted internet
// callers can never spoof X-Forwarded-For headers.
func validateTrustedProxies(prefixes []netip.Prefix) error {
	for _, p := range prefixes {
		if !p.IsValid() {
			return fmt.Errorf("invalid RURU_TRUSTED_PROXIES entry: %q", p.String())
		}
		addr := p.Addr().Unmap()
		bits := p.Bits()
		isLocal := addr.IsLoopback() || addr.IsPrivate() || addr.IsLinkLocalUnicast()
		if addr.Is4() {
			if bits < 8 || (!isLocal && bits < 24) {
				return fmt.Errorf("RURU_TRUSTED_PROXIES refuses wide public CIDR %s (B-052 R2.5); list only your reverse proxy IP or private subnet", p.String())
			}
		} else {
			if bits < 32 || (!isLocal && bits < 64) {
				return fmt.Errorf("RURU_TRUSTED_PROXIES refuses wide public CIDR %s (B-052 R2.5); list only your reverse proxy IP or private subnet", p.String())
			}
		}
	}
	return nil
}

func isValidConsoleHostname(host string) bool {
	h := strings.TrimSpace(host)
	if h == "" || len(h) > 253 {
		return false
	}
	if net.ParseIP(h) != nil {
		return false // WebAuthn forbids IP literals as RP ID (B-012)
	}
	if strings.ContainsAny(h, " /\\:*?\"<>|@") || strings.HasPrefix(h, ".") || strings.HasSuffix(h, ".") {
		return false
	}
	// Reject WHATWG IPv4 numeric forms (e.g. 123456, 2130706433, 0x7f000001, 0177.0.0.1, 127.1).
	if isWHATWGIPv4Number(h) {
		return false
	}
	labels := strings.Split(h, ".")
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 || strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") {
			return false
		}
		for _, r := range label {
			isAlphaNum := (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9')
			if !isAlphaNum && r != '-' {
				return false
			}
		}
	}
	// Per RFC 1123 / WHATWG URL standard, a DNS host's last label must never be
	// all digits (prevents browsers interpreting e.g. "123456" or "host.123" as numeric IPv4).
	last := labels[len(labels)-1]
	return !isAllDigits(last)
}

func isAllDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// isWHATWGIPv4Number reports whether host parses as a WHATWG URL IPv4 number
// (1 to 4 dot-separated decimal, 0x-hex, or 0-octal integer parts).
func isWHATWGIPv4Number(host string) bool {
	parts := strings.Split(host, ".")
	if len(parts) == 0 || len(parts) > 4 {
		return false
	}
	for _, p := range parts {
		if !isWHATWGIPv4Part(p) {
			return false
		}
	}
	return true
}

func isWHATWGIPv4Part(p string) bool {
	if p == "" {
		return false
	}
	if strings.HasPrefix(p, "0x") || strings.HasPrefix(p, "0X") {
		hexPart := p[2:]
		if hexPart == "" {
			return false
		}
		for i := 0; i < len(hexPart); i++ {
			c := hexPart[i]
			ok := (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
			if !ok {
				return false
			}
		}
		return true
	}
	if len(p) > 1 && p[0] == '0' {
		for i := 1; i < len(p); i++ {
			if p[i] < '0' || p[i] > '7' {
				return false
			}
		}
		return true
	}
	return isAllDigits(p)
}
