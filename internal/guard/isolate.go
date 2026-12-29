// SPDX-License-Identifier: AGPL-3.0-only
package guard

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Offline release code entropy and brute-force rate-limit defaults.
const (
	OfflineCodeMinBytes         = 16 // 128 bits minimum entropy
	DefaultOfflineMaxFailures   = 5
	DefaultOfflineLockoutWindow = 5 * time.Minute
)

var offlineBase32 = base32.StdEncoding.WithPadding(base32.NoPadding)

// Sentinel errors for network isolation.
var (
	ErrNoServerEndpoint       = errors.New("isolation refused: at least one valid Ruru Server IP and port is required")
	ErrCriticalAssetIsolation = errors.New("isolation refused: critical asset devices can never be isolated automatically")
	ErrAgentBinaryRequired    = errors.New("isolation refused: absolute agent binary path is required for WFP app scoping")
	ErrInvalidOfflineCode     = errors.New("invalid offline isolation release code")
	ErrWeakOfflineCode        = errors.New("offline release code must carry at least 128 bits of entropy")
	ErrOfflineCodeRateLimited = errors.New("offline release code rate limited after too many failed attempts")
	ErrUnsupportedPlatform    = errors.New("native Windows response action is only supported on Windows")
)

// ServerEndpoint identifies a resolved Ruru Server IP and TCP port that MUST
// remain reachable strictly by the Ruru agent binary while isolated.
type ServerEndpoint struct {
	IP   netip.Addr `json:"ip"`
	Port uint16     `json:"port"`
}

// String returns the host:port representation for comparison and logging.
func (e ServerEndpoint) String() string {
	return netip.AddrPortFrom(e.IP, e.Port).String()
}

// IsolateRequest configures persistent WFP network isolation (ADR-029).
// All DNS traffic is blocked during isolation to prevent DNS exfiltration;
// Server names must be resolved to concrete IPs before calling Isolate, and
// the Server permit filter is scoped to AgentBinaryPath via ALE App ID.
type IsolateRequest struct {
	ServerEndpoints        []ServerEndpoint `json:"server_endpoints"`
	AgentBinaryPath        string           `json:"agent_binary_path,omitempty"`
	AllowDHCP              bool             `json:"allow_dhcp"`
	CriticalAsset          bool             `json:"critical_asset"`
	HumanApproved          bool             `json:"human_approved"`
	OfflineReleaseCodeHash string           `json:"offline_release_code_hash,omitempty"` // 64-char hex SHA-256
}

// IsolationStatus describes the current device isolation state.
type IsolationStatus struct {
	Isolated        bool             `json:"isolated"`
	Since           time.Time        `json:"since,omitempty"`
	FilterIDs       []uint64         `json:"filter_ids,omitempty"`
	AllowedSrv      []ServerEndpoint `json:"allowed_servers,omitempty"`
	AgentBinaryPath string           `json:"agent_binary_path,omitempty"`
}

// IsolationBackend abstracts OS packet filtering (persistent WFP sublayer on Windows).
type IsolationBackend interface {
	ApplyIsolation(spec IsolateRequest) ([]uint64, error)
	ClearIsolation() error
	IsIsolated() (bool, error)
}

// Isolator manages persistent host isolation and release (including single-use
// rate-limited offline recovery).
type Isolator struct {
	backend       IsolationBackend
	now           func() time.Time
	maxFailures   int
	lockoutWindow time.Duration

	mu               sync.Mutex
	isolated         bool
	since            time.Time
	filterIDs        []uint64
	allowedServers   []ServerEndpoint
	agentBinaryPath  string
	allowDHCP        bool
	offlineHashBytes []byte
	failedAttempts   []time.Time
}

// NewIsolator creates an Isolator backed by backend (defaults to native WFP on Windows).
func NewIsolator(backend IsolationBackend) *Isolator {
	if backend == nil {
		backend = NewOSIsolationBackend()
	}
	return &Isolator{
		backend:       backend,
		now:           time.Now,
		maxFailures:   DefaultOfflineMaxFailures,
		lockoutWindow: DefaultOfflineLockoutWindow,
	}
}

// GenerateOfflineReleaseCode generates a cryptographically random 128-bit
// offline release code formatted in readable groups and returns both the code
// (shown once to the admin / printed for break-glass use) and its SHA-256 hex
// hash stored on the agent.
func GenerateOfflineReleaseCode() (code string, hashHex string, err error) {
	raw := make([]byte, OfflineCodeMinBytes)
	if _, err := rand.Read(raw); err != nil {
		return "", "", fmt.Errorf("generate offline release code: %w", err)
	}
	encoded := offlineBase32.EncodeToString(raw) // 26 uppercase base32 chars
	formatted := fmt.Sprintf("%s-%s-%s-%s-%s",
		encoded[0:5], encoded[5:10], encoded[10:15], encoded[15:20], encoded[20:26])
	h, err := HashOfflineReleaseCode(formatted)
	if err != nil {
		return "", "", err
	}
	return formatted, h, nil
}

// NormalizeOfflineReleaseCode strips whitespace and hyphens, uppercases, and
// verifies that code decodes to at least 128 bits (16 bytes) of base32 data.
func NormalizeOfflineReleaseCode(code string) (string, error) {
	cleaned := strings.ToUpper(strings.TrimSpace(code))
	cleaned = strings.ReplaceAll(cleaned, "-", "")
	cleaned = strings.ReplaceAll(cleaned, " ", "")
	if cleaned == "" {
		return "", ErrWeakOfflineCode
	}
	raw, err := offlineBase32.DecodeString(cleaned)
	if err != nil || len(raw) < OfflineCodeMinBytes {
		return "", ErrWeakOfflineCode
	}
	return cleaned, nil
}

// HashOfflineReleaseCode validates >= 128 bits of entropy and hashes the
// canonical offline release code with SHA-256.
func HashOfflineReleaseCode(code string) (string, error) {
	canonical, err := NormalizeOfflineReleaseCode(code)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256([]byte(canonical))
	return hex.EncodeToString(sum[:]), nil
}

// LookupFunc resolves a hostname into IP addresses before isolation is applied.
type LookupFunc func(ctx context.Context, host string) ([]netip.Addr, error)

// ResolveServerEndpoints resolves host:port entries (IP literals or DNS names)
// into concrete, valid, deduplicated ServerEndpoint IP/port pairs before
// installing WFP isolation filters so DNS can be blocked completely during
// isolation.
func ResolveServerEndpoints(ctx context.Context, hostPorts []string, lookup LookupFunc) ([]ServerEndpoint, error) {
	if len(hostPorts) == 0 {
		return nil, ErrNoServerEndpoint
	}
	if lookup == nil {
		lookup = func(ctx context.Context, host string) ([]netip.Addr, error) {
			return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		}
	}

	seen := make(map[string]struct{})
	var out []ServerEndpoint
	for _, raw := range hostPorts {
		host, portStr, err := net.SplitHostPort(strings.TrimSpace(raw))
		if err != nil {
			return nil, fmt.Errorf("%w: invalid host:port %q", ErrNoServerEndpoint, raw)
		}
		portNum, err := strconv.Atoi(portStr)
		if err != nil || portNum < 1 || portNum > 65535 {
			return nil, fmt.Errorf("%w: invalid port in %q", ErrNoServerEndpoint, raw)
		}
		port := uint16(portNum) // #nosec G115 -- range validated [1, 65535] above.

		var addrs []netip.Addr
		if ip, err := netip.ParseAddr(host); err == nil {
			addrs = []netip.Addr{ip.Unmap()}
		} else {
			resolved, err := lookup(ctx, host)
			if err != nil {
				return nil, fmt.Errorf("resolve server %q: %w", host, err)
			}
			addrs = resolved
		}

		for _, ip := range addrs {
			ip = ip.Unmap()
			if !ip.IsValid() || ip.IsUnspecified() || ip.IsMulticast() || ip.Zone() != "" {
				continue
			}
			key := ip.String() + ":" + strconv.Itoa(int(port))
			if _, dup := seen[key]; dup {
				continue
			}
			seen[key] = struct{}{}
			out = append(out, ServerEndpoint{IP: ip, Port: port})
		}
	}
	if len(out) == 0 {
		return nil, ErrNoServerEndpoint
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].IP != out[j].IP {
			return out[i].IP.Less(out[j].IP)
		}
		return out[i].Port < out[j].Port
	})
	return out, nil
}

// Isolate validates req and installs persistent isolation filters allowing only
// loopback, optional DHCP, and the resolved Ruru Server IP(s) scoped strictly
// to the Ruru agent binary. All DNS and all other network traffic is blocked.
func (i *Isolator) Isolate(req IsolateRequest) (IsolationStatus, error) {
	if req.CriticalAsset && !req.HumanApproved {
		return IsolationStatus{}, ErrCriticalAssetIsolation
	}
	if err := validateServerEndpoints(req.ServerEndpoints); err != nil {
		return IsolationStatus{}, err
	}

	agentPath := strings.TrimSpace(req.AgentBinaryPath)
	if agentPath == "" {
		exe, err := os.Executable()
		if err != nil {
			return IsolationStatus{}, fmt.Errorf("%w: %v", ErrAgentBinaryRequired, err)
		}
		agentPath = exe
	}
	if !filepath.IsAbs(agentPath) {
		return IsolationStatus{}, fmt.Errorf("%w: %q is not absolute", ErrAgentBinaryRequired, agentPath)
	}
	req.AgentBinaryPath = filepath.Clean(agentPath)

	var hashBytes []byte
	if req.OfflineReleaseCodeHash != "" {
		b, err := hex.DecodeString(strings.ToLower(strings.TrimSpace(req.OfflineReleaseCodeHash)))
		if err != nil || len(b) != sha256.Size {
			return IsolationStatus{}, fmt.Errorf("offline_release_code_hash must be 64 hex chars")
		}
		hashBytes = b
	}

	filterIDs, err := i.backend.ApplyIsolation(req)
	if err != nil {
		return IsolationStatus{}, fmt.Errorf("apply isolation: %w", err)
	}

	i.mu.Lock()
	defer i.mu.Unlock()
	i.isolated = true
	i.since = i.now().UTC()
	i.filterIDs = append([]uint64(nil), filterIDs...)
	i.allowedServers = append([]ServerEndpoint(nil), req.ServerEndpoints...)
	i.agentBinaryPath = req.AgentBinaryPath
	i.allowDHCP = req.AllowDHCP
	zeroBytes(i.offlineHashBytes)
	i.offlineHashBytes = hashBytes
	i.failedAttempts = nil

	return IsolationStatus{
		Isolated:        true,
		Since:           i.since,
		FilterIDs:       append([]uint64(nil), i.filterIDs...),
		AllowedSrv:      append([]ServerEndpoint(nil), i.allowedServers...),
		AgentBinaryPath: i.agentBinaryPath,
	}, nil
}

// RefreshServerEndpoints updates the allowed Server IPs while the device is
// isolated using fresh IPs received over the agent's own authenticated Server
// channel (never via host DNS).
func (i *Isolator) RefreshServerEndpoints(endpoints []ServerEndpoint) (IsolationStatus, error) {
	if err := validateServerEndpoints(endpoints); err != nil {
		return IsolationStatus{}, err
	}

	i.mu.Lock()
	if !i.isolated {
		i.mu.Unlock()
		return IsolationStatus{Isolated: false, AgentBinaryPath: ""}, nil
	}
	spec := IsolateRequest{
		ServerEndpoints: append([]ServerEndpoint(nil), endpoints...),
		AgentBinaryPath: i.agentBinaryPath,
		AllowDHCP:       i.allowDHCP,
	}
	i.mu.Unlock()

	if err := i.backend.ClearIsolation(); err != nil {
		return IsolationStatus{}, fmt.Errorf("clear old isolation filters: %w", err)
	}
	filterIDs, err := i.backend.ApplyIsolation(spec)
	if err != nil {
		return IsolationStatus{}, fmt.Errorf("re-apply refreshed isolation filters: %w", err)
	}

	i.mu.Lock()
	defer i.mu.Unlock()
	i.filterIDs = append([]uint64(nil), filterIDs...)
	i.allowedServers = append([]ServerEndpoint(nil), endpoints...)
	return IsolationStatus{
		Isolated:        true,
		Since:           i.since,
		FilterIDs:       append([]uint64(nil), i.filterIDs...),
		AllowedSrv:      append([]ServerEndpoint(nil), i.allowedServers...),
		AgentBinaryPath: i.agentBinaryPath,
	}, nil
}

// Release removes all persistent Ruru isolation filters and clears any stored
// single-use offline release code hash.
func (i *Isolator) Release() (IsolationStatus, error) {
	if err := i.backend.ClearIsolation(); err != nil {
		return IsolationStatus{}, fmt.Errorf("clear isolation: %w", err)
	}
	i.mu.Lock()
	defer i.mu.Unlock()
	i.isolated = false
	i.since = time.Time{}
	i.filterIDs = nil
	i.allowedServers = nil
	i.agentBinaryPath = ""
	i.allowDHCP = false
	zeroBytes(i.offlineHashBytes)
	i.offlineHashBytes = nil
	i.failedAttempts = nil
	return IsolationStatus{Isolated: false, AgentBinaryPath: ""}, nil
}

// ReleaseWithOfflineCode verifies code in constant time against the stored
// single-use SHA-256 offline release code hash, enforces brute-force rate
// limiting on failed attempts, and clears the hash on success so it cannot be
// reused.
func (i *Isolator) ReleaseWithOfflineCode(code string) (IsolationStatus, error) {
	now := i.now().UTC()

	i.mu.Lock()
	i.pruneFailedLocked(now)
	if len(i.failedAttempts) >= i.maxFailures {
		i.mu.Unlock()
		return IsolationStatus{}, ErrOfflineCodeRateLimited
	}
	if !i.isolated || len(i.offlineHashBytes) != sha256.Size {
		i.mu.Unlock()
		return IsolationStatus{}, ErrInvalidOfflineCode
	}
	expected := append([]byte(nil), i.offlineHashBytes...)
	i.mu.Unlock()

	canonical, err := NormalizeOfflineReleaseCode(code)
	if err != nil {
		i.recordFailedAttempt(now)
		return IsolationStatus{}, ErrInvalidOfflineCode
	}
	got := sha256.Sum256([]byte(canonical))
	if subtle.ConstantTimeCompare(got[:], expected) != 1 {
		i.recordFailedAttempt(now)
		return IsolationStatus{}, ErrInvalidOfflineCode
	}

	// Single-use: consume and zero the stored hash immediately before releasing.
	i.mu.Lock()
	zeroBytes(i.offlineHashBytes)
	i.offlineHashBytes = nil
	i.failedAttempts = nil
	i.mu.Unlock()

	return i.Release()
}

// Status returns the current isolation state.
func (i *Isolator) Status() IsolationStatus {
	i.mu.Lock()
	defer i.mu.Unlock()
	return IsolationStatus{
		Isolated:        i.isolated,
		Since:           i.since,
		FilterIDs:       append([]uint64(nil), i.filterIDs...),
		AllowedSrv:      append([]ServerEndpoint(nil), i.allowedServers...),
		AgentBinaryPath: i.agentBinaryPath,
	}
}

func (i *Isolator) recordFailedAttempt(at time.Time) {
	i.mu.Lock()
	defer i.mu.Unlock()
	i.pruneFailedLocked(at)
	i.failedAttempts = append(i.failedAttempts, at)
}

func (i *Isolator) pruneFailedLocked(now time.Time) {
	cutoff := now.Add(-i.lockoutWindow)
	kept := i.failedAttempts[:0]
	for _, ts := range i.failedAttempts {
		if ts.After(cutoff) {
			kept = append(kept, ts)
		}
	}
	i.failedAttempts = kept
}

func validateServerEndpoints(eps []ServerEndpoint) error {
	if len(eps) == 0 {
		return ErrNoServerEndpoint
	}
	for _, ep := range eps {
		ip := ep.IP.Unmap()
		if !ip.IsValid() || ip.IsUnspecified() || ip.IsMulticast() || ip.Zone() != "" || ep.Port == 0 {
			return fmt.Errorf("%w: invalid endpoint %v:%d", ErrNoServerEndpoint, ep.IP, ep.Port)
		}
	}
	return nil
}

func zeroBytes(b []byte) {
	for idx := range b {
		b[idx] = 0
	}
}
