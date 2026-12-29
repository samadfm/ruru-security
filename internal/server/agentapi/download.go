// SPDX-License-Identifier: AGPL-3.0-only
package agentapi

import (
	"container/list"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	gosync "sync"
	"time"
)

const (
	// maxAgentBinaryBytes bounds the largest agent binary served over HTTPS.
	maxAgentBinaryBytes = 64 << 20 // 64 MiB
	// defaultDownloadLimit caps downloads per client IP/prefix within defaultDownloadWindow.
	defaultDownloadLimit = 20
	// defaultDownloadWindow is the rate-limit window per IPv4 address or IPv6 /64 prefix.
	defaultDownloadWindow = 10 * time.Minute
	// defaultMaxTrackedDownloadKeys bounds the LRU rate-limit table against memory exhaustion.
	defaultMaxTrackedDownloadKeys = 10000
	// defaultMaxConcurrentDownloads caps simultaneous binary downloads globally (B-008).
	defaultMaxConcurrentDownloads = 10
	// defaultDownloadWriteTimeout sets a per-response write deadline for slow-reader protection.
	defaultDownloadWriteTimeout = 2 * time.Minute
	// defaultRetryAfterSeconds is returned with 503 Service Unavailable when all slots are busy.
	defaultRetryAfterSeconds = "5"
)

// allowedAgentTarget describes a single allow-listed release binary.
type allowedAgentTarget struct {
	relPath  string // relative to ReleaseDir (using forward slashes for os.OpenRoot)
	filename string // Content-Disposition download filename
}

// allowedAgentTargets is the strict fixed allow-list for GET /agent/v1/download/{os}/{arch}.
// No path segments from the request are ever joined directly onto disk paths.
var allowedAgentTargets = map[string]allowedAgentTarget{
	"windows/amd64":        {relPath: "windows-amd64/ruru-agent.exe", filename: "ruru-agent.exe"},
	"windows/tray":         {relPath: "windows-amd64/ruru-tray.exe", filename: "ruru-tray.exe"},
	"windows/updater":      {relPath: "windows-amd64/ruru-agent-updater.exe", filename: "ruru-agent-updater.exe"},
	"linux/amd64":          {relPath: "linux-amd64/ruru-agent", filename: "ruru-agent"},
	"linux/amd64-updater":  {relPath: "linux-amd64/ruru-agent-updater", filename: "ruru-agent-updater"},
	"linux/arm64":          {relPath: "linux-arm64/ruru-agent", filename: "ruru-agent"},
	"linux/arm64-updater":  {relPath: "linux-arm64/ruru-agent-updater", filename: "ruru-agent-updater"},
	"darwin/amd64":         {relPath: "darwin-amd64/ruru-agent", filename: "ruru-agent"},
	"darwin/amd64-updater": {relPath: "darwin-amd64/ruru-agent-updater", filename: "ruru-agent-updater"},
	"darwin/arm64":         {relPath: "darwin-arm64/ruru-agent", filename: "ruru-agent"},
	"darwin/arm64-updater": {relPath: "darwin-arm64/ruru-agent-updater", filename: "ruru-agent-updater"},
}

type cachedBinaryHash struct {
	size    int64
	modTime time.Time
	sha256  string
}

type ipDownloadEntry struct {
	key         string
	windowStart time.Time
	count       int
}

// BinaryServer serves only the allow-listed release binaries on the agent port
// (GET /agent/v1/download/{os}/{arch}) with a global concurrency cap, per-response
// write deadline, bounded LRU per-IP/IPv6-/64 rate limiter, optional HMAC-signed
// download links, no directory listing, and SHA-256 integrity headers (B-008).
type BinaryServer struct {
	ReleaseDir            string
	Now                   func() time.Time
	MaxPerIP              int
	Window                time.Duration
	MaxTrackedKeys        int
	MaxConcurrent         int
	WriteTimeout          time.Duration
	DownloadHMACKey       []byte
	RequireSignedDownload bool
	TrustedProxies        []netip.Prefix
	IsTokenActive         func(ctx context.Context, tokenID string) (bool, error)

	// afterAcquireHook is an unexported test seam called after acquiring a download slot.
	afterAcquireHook func()

	mu     gosync.Mutex
	active int
	hashes map[string]cachedBinaryHash
	ipMap  map[string]*list.Element
	ipLRU  *list.List
}

// Routes registers the agent binary download endpoint on the agent mux.
func (b *BinaryServer) Routes(mux *http.ServeMux) {
	mux.HandleFunc("GET /agent/v1/download/{os}/{arch}", b.handleDownload)
}

func (b *BinaryServer) now() time.Time {
	if b.Now != nil {
		return b.Now()
	}
	return time.Now()
}

func (b *BinaryServer) limit() (int, time.Duration, int) {
	maxN := b.MaxPerIP
	if maxN <= 0 {
		maxN = defaultDownloadLimit
	}
	win := b.Window
	if win <= 0 {
		win = defaultDownloadWindow
	}
	maxKeys := b.MaxTrackedKeys
	if maxKeys <= 0 {
		maxKeys = defaultMaxTrackedDownloadKeys
	}
	return maxN, win, maxKeys
}

func (b *BinaryServer) maxConcurrent() int {
	if b.MaxConcurrent > 0 {
		return b.MaxConcurrent
	}
	return defaultMaxConcurrentDownloads
}

func (b *BinaryServer) writeTimeout() time.Duration {
	if b.WriteTimeout > 0 {
		return b.WriteTimeout
	}
	return defaultDownloadWriteTimeout
}

func (b *BinaryServer) acquireSlot() bool {
	capN := b.maxConcurrent()
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.active >= capN {
		return false
	}
	b.active++
	return true
}

func (b *BinaryServer) releaseSlot() {
	b.mu.Lock()
	if b.active > 0 {
		b.active--
	}
	b.mu.Unlock()
}

// TrackedKeyCount returns the current number of rate-limit buckets tracked in the bounded LRU.
func (b *BinaryServer) TrackedKeyCount() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return len(b.ipMap)
}

// ParseTrustedProxies parses a comma-separated list of IP addresses or CIDR
// prefixes (for example "127.0.0.1/32,172.18.0.0/16") into normalised netip
// prefixes for trusted reverse proxy X-Forwarded-For extraction (A1).
// An empty string returns nil, nil (X-Forwarded-For is ignored by default).
func ParseTrustedProxies(raw string) ([]netip.Prefix, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, nil
	}
	parts := strings.Split(trimmed, ",")
	out := make([]netip.Prefix, 0, len(parts))
	for _, part := range parts {
		item := strings.TrimSpace(part)
		if item == "" {
			continue
		}
		if strings.Contains(item, "/") {
			pfx, err := netip.ParsePrefix(item)
			if err != nil {
				return nil, fmt.Errorf("invalid trusted proxy CIDR %q: %w", item, err)
			}
			addr := pfx.Addr().Unmap()
			bits := pfx.Bits()
			if pfx.Addr().Is4In6() && bits >= 96 {
				bits -= 96
			}
			out = append(out, netip.PrefixFrom(addr, bits).Masked())
			continue
		}
		addr, err := netip.ParseAddr(item)
		if err != nil {
			return nil, fmt.Errorf("invalid trusted proxy IP %q: %w", item, err)
		}
		addr = addr.Unmap()
		out = append(out, netip.PrefixFrom(addr, addr.BitLen()))
	}
	return out, nil
}

func ipInTrustedProxies(addr netip.Addr, trusted []netip.Prefix) bool {
	if !addr.IsValid() || len(trusted) == 0 {
		return false
	}
	unmapped := addr.Unmap()
	for _, pfx := range trusted {
		if pfx.Contains(unmapped) {
			return true
		}
	}
	return false
}

// ResolveClientIP returns the effective client IP for rate limiting (A1).
// When trusted is empty or remoteAddr is not inside trusted, X-Forwarded-For
// is ignored completely. When remoteAddr is inside trusted, X-Forwarded-For is
// walked right-to-left, skipping trusted proxy hops and stopping at the first
// non-trusted valid IP so callers cannot spoof leftmost entries.
func ResolveClientIP(remoteAddr, xForwardedFor string, trusted []netip.Prefix) string {
	host := strings.TrimSpace(remoteAddr)
	if h, _, err := net.SplitHostPort(host); err == nil && h != "" {
		host = h
	}
	peer, err := netip.ParseAddr(host)
	if err != nil {
		return host
	}
	peer = peer.Unmap()
	if !ipInTrustedProxies(peer, trusted) {
		return peer.String()
	}
	xff := strings.TrimSpace(xForwardedFor)
	if xff == "" {
		return peer.String()
	}
	hops := strings.Split(xff, ",")
	for i := len(hops) - 1; i >= 0; i-- {
		hop := strings.TrimSpace(hops[i])
		if hop == "" {
			return peer.String()
		}
		ip, parseErr := netip.ParseAddr(hop)
		if parseErr != nil {
			return peer.String()
		}
		ip = ip.Unmap()
		if !ipInTrustedProxies(ip, trusted) {
			return ip.String()
		}
	}
	return peer.String()
}

// downloadRateLimitKey normalises a resolved client IP into a rate-limit bucket
// key: exact IPv4 address for IPv4 (including IPv4-mapped IPv6), or masked /64
// CIDR prefix for IPv6 so a single IPv6 subscriber cannot bypass limits by
// rotating interface identifiers.
func downloadRateLimitKey(clientAddr string) string {
	host := strings.TrimSpace(clientAddr)
	if h, _, err := net.SplitHostPort(host); err == nil && h != "" {
		host = h
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return host
	}
	addr = addr.Unmap()
	if addr.Is6() {
		return netip.PrefixFrom(addr, 64).Masked().String()
	}
	return addr.String()
}

func (b *BinaryServer) allowIP(remoteAddr, xForwardedFor string) bool {
	clientIP := ResolveClientIP(remoteAddr, xForwardedFor, b.TrustedProxies)
	key := downloadRateLimitKey(clientIP)
	maxN, win, maxKeys := b.limit()
	now := b.now()

	b.mu.Lock()
	defer b.mu.Unlock()
	if b.ipMap == nil {
		b.ipMap = make(map[string]*list.Element)
		b.ipLRU = list.New()
	}
	if elem, ok := b.ipMap[key]; ok {
		b.ipLRU.MoveToFront(elem)
		entry := elem.Value.(*ipDownloadEntry)
		if now.Sub(entry.windowStart) >= win {
			entry.windowStart = now
			entry.count = 1
			return true
		}
		if entry.count >= maxN {
			return false
		}
		entry.count++
		return true
	}

	for b.ipLRU.Len() >= maxKeys {
		oldest := b.ipLRU.Back()
		if oldest == nil {
			break
		}
		oldEntry := oldest.Value.(*ipDownloadEntry)
		delete(b.ipMap, oldEntry.key)
		b.ipLRU.Remove(oldest)
	}

	entry := &ipDownloadEntry{
		key:         key,
		windowStart: now,
		count:       1,
	}
	b.ipMap[key] = b.ipLRU.PushFront(entry)
	return true
}

// SignDownloadQuery computes an HMAC-SHA256 query string
// ("tid=<tokenID>&exp=<unix>&sig=<hex>") authorizing downloads of target
// (for example "windows/amd64") bound to enrollment tokenID until expiresAt (A1).
func SignDownloadQuery(key []byte, target, tokenID string, expiresAt time.Time) string {
	tokenID = strings.TrimSpace(tokenID)
	if len(key) == 0 || target == "" || tokenID == "" {
		return ""
	}
	expUnix := expiresAt.UTC().Unix()
	sigHex := computeDownloadSignature(key, target, tokenID, expUnix)
	return fmt.Sprintf("tid=%s&exp=%d&sig=%s", url.QueryEscape(tokenID), expUnix, sigHex)
}

func computeDownloadSignature(key []byte, target, tokenID string, expUnix int64) string {
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte("ruru-download-v2|"))
	_, _ = mac.Write([]byte(target))
	_, _ = mac.Write([]byte("|"))
	_, _ = mac.Write([]byte(tokenID))
	_, _ = mac.Write([]byte("|"))
	_, _ = mac.Write([]byte(strconv.FormatInt(expUnix, 10)))
	return hex.EncodeToString(mac.Sum(nil))
}

func (b *BinaryServer) verifyDownloadSignature(r *http.Request, targetKey string) bool {
	q := r.URL.Query()
	tidStr := strings.TrimSpace(q.Get("tid"))
	expStr := strings.TrimSpace(q.Get("exp"))
	sigStr := strings.TrimSpace(q.Get("sig"))

	if !b.RequireSignedDownload {
		// If signature parameters are absent and signed downloads are optional, allow.
		if tidStr == "" && expStr == "" && sigStr == "" {
			return true
		}
		// If parameters were supplied without a configured signing key, ignore them cleanly.
		if len(b.DownloadHMACKey) == 0 {
			return true
		}
	}

	if len(b.DownloadHMACKey) == 0 || tidStr == "" || expStr == "" || sigStr == "" {
		return false
	}
	expUnix, err := strconv.ParseInt(expStr, 10, 64)
	if err != nil || expUnix <= 0 {
		return false
	}
	if b.now().UTC().Unix() > expUnix {
		return false
	}
	gotSig, err := hex.DecodeString(sigStr)
	if err != nil || len(gotSig) != sha256.Size {
		return false
	}
	wantSigHex := computeDownloadSignature(b.DownloadHMACKey, targetKey, tidStr, expUnix)
	wantSig, err := hex.DecodeString(wantSigHex)
	if err != nil {
		return false
	}
	if !hmac.Equal(gotSig, wantSig) {
		return false
	}
	if b.IsTokenActive != nil {
		active, checkErr := b.IsTokenActive(r.Context(), tidStr)
		if checkErr != nil || !active {
			return false
		}
	}
	return true
}

// CatalogSHA256 computes and returns the lowercase hex SHA-256 digests of every
// allow-listed release binary currently staged in ReleaseDir.
func (b *BinaryServer) CatalogSHA256() map[string]string {
	out := make(map[string]string)
	if b == nil || b.ReleaseDir == "" {
		return out
	}
	root, err := os.OpenRoot(b.ReleaseDir)
	if err != nil {
		return out
	}
	defer func() { _ = root.Close() }()

	for key, target := range allowedAgentTargets {
		sum, _, err := b.hashFromRoot(root, key, target.relPath)
		if err == nil && sum != "" {
			out[key] = sum
		}
	}
	return out
}

func (b *BinaryServer) hashFromRoot(root *os.Root, key, relPath string) (string, int64, error) {
	info, err := root.Lstat(relPath)
	if err != nil {
		return "", 0, err
	}
	if !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > maxAgentBinaryBytes {
		return "", 0, errors.New("invalid agent binary")
	}

	b.mu.Lock()
	if cached, ok := b.hashes[key]; ok && cached.size == info.Size() && cached.modTime.Equal(info.ModTime()) {
		b.mu.Unlock()
		return cached.sha256, info.Size(), nil
	}
	b.mu.Unlock()

	f, err := root.Open(relPath)
	if err != nil {
		return "", 0, err
	}
	defer func() { _ = f.Close() }()

	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(f, maxAgentBinaryBytes+1))
	if err != nil || n != info.Size() {
		return "", 0, errors.New("failed to hash agent binary")
	}
	sum := hex.EncodeToString(h.Sum(nil))

	b.mu.Lock()
	if b.hashes == nil {
		b.hashes = make(map[string]cachedBinaryHash)
	}
	b.hashes[key] = cachedBinaryHash{
		size:    info.Size(),
		modTime: info.ModTime(),
		sha256:  sum,
	}
	b.mu.Unlock()
	return sum, info.Size(), nil
}

func (b *BinaryServer) handleDownload(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")

	if !b.allowIP(r.RemoteAddr, r.Header.Get("X-Forwarded-For")) {
		http.Error(w, `{"error":"rate limit exceeded"}`, http.StatusTooManyRequests)
		return
	}

	targetKey := r.PathValue("os") + "/" + r.PathValue("arch")
	target, ok := allowedAgentTargets[targetKey]
	if !ok {
		http.Error(w, `{"error":"unsupported target"}`, http.StatusNotFound)
		return
	}
	if !b.verifyDownloadSignature(r, targetKey) {
		http.Error(w, `{"error":"valid signed download link required"}`, http.StatusForbidden)
		return
	}
	if b.ReleaseDir == "" {
		http.Error(w, `{"error":"agent binary not staged"}`, http.StatusNotFound)
		return
	}

	if !b.acquireSlot() {
		w.Header().Set("Retry-After", defaultRetryAfterSeconds)
		http.Error(w, `{"error":"too many concurrent downloads"}`, http.StatusServiceUnavailable)
		return
	}
	defer b.releaseSlot()
	if b.afterAcquireHook != nil {
		b.afterAcquireHook()
	}

	root, err := os.OpenRoot(b.ReleaseDir)
	if err != nil {
		http.Error(w, `{"error":"agent binary not staged"}`, http.StatusNotFound)
		return
	}
	defer func() { _ = root.Close() }()

	sum, size, err := b.hashFromRoot(root, targetKey, target.relPath)
	if err != nil {
		http.Error(w, `{"error":"agent binary not staged"}`, http.StatusNotFound)
		return
	}

	f, err := root.Open(target.relPath)
	if err != nil {
		http.Error(w, `{"error":"agent binary unavailable"}`, http.StatusNotFound)
		return
	}
	defer func() { _ = f.Close() }()

	// Bound slow-reader responses with a per-response write deadline (B-008).
	rc := http.NewResponseController(w)
	_ = rc.SetWriteDeadline(b.now().Add(b.writeTimeout()))

	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", `attachment; filename="`+target.filename+`"`)
	w.Header().Set("X-Ruru-SHA256", sum)
	w.WriteHeader(http.StatusOK)
	_, _ = io.CopyN(w, f, size)
}

// DetectReleaseDir locates the directory containing cross-built release binaries
// (checking explicitDir, <exeDir>/releases, <dataDir>/releases, and repo dist/release).
func DetectReleaseDir(explicitDir, dataDir string) string {
	candidates := []string{}
	if explicitDir != "" {
		candidates = append(candidates, explicitDir)
	}
	if exe, err := os.Executable(); err == nil && exe != "" {
		candidates = append(candidates, filepath.Join(filepath.Dir(exe), "releases"))
	}
	if dataDir != "" {
		candidates = append(candidates, filepath.Join(dataDir, "releases"))
	}
	if cwd, err := os.Getwd(); err == nil && cwd != "" {
		candidates = append(candidates, filepath.Join(cwd, "dist", "release"))
	}
	for _, dir := range candidates {
		if info, err := os.Stat(dir); err == nil && info.IsDir() {
			if _, err := os.Stat(filepath.Join(dir, "windows-amd64", "ruru-agent.exe")); err == nil {
				return dir
			}
			if _, err := os.Stat(filepath.Join(dir, "linux-amd64", "ruru-agent")); err == nil {
				return dir
			}
		}
	}
	return explicitDir
}
