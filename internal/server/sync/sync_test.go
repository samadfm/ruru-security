// SPDX-License-Identifier: AGPL-3.0-only
package sync

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"net/url"
	stdsync "sync"
	"sync/atomic"
	"testing"
	"time"
)

func makeTestCert(t testing.TB, cn string, uris []string, isCA bool, clientAuth bool) *x509.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	var parsedURIs []*url.URL
	for _, raw := range uris {
		u, err := url.Parse(raw)
		if err != nil {
			t.Fatalf("url.Parse(%q): %v", raw, err)
		}
		parsedURIs = append(parsedURIs, u)
	}
	var eku []x509.ExtKeyUsage
	if clientAuth {
		eku = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(42),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  isCA,
		BasicConstraintsValid: true,
		ExtKeyUsage:           eku,
		URIs:                  parsedURIs,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("ParseCertificate: %v", err)
	}
	return cert
}

func TestExtractCertIdentity(t *testing.T) {
	t.Parallel()

	tenantA := "11111111-1111-1111-1111-111111111111"
	tenantB := "22222222-2222-2222-2222-222222222222"
	device1 := "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
	device2 := "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb"

	good := makeTestCert(t, device1, []string{"urn:ruru:tenant:" + tenantA}, false, true)
	id, err := ExtractCertIdentity(good)
	if err != nil || id.TenantID != tenantA || id.DeviceID != device1 {
		t.Fatalf("valid cert rejected: id=%+v err=%v", id, err)
	}

	// Matching device SAN URI + CN succeeds.
	goodBoth := makeTestCert(t, device1, []string{"urn:ruru:tenant:" + tenantA, "urn:ruru:device:" + device1}, false, true)
	if _, err := ExtractCertIdentity(goodBoth); err != nil {
		t.Fatalf("matching CN+device URI rejected: %v", err)
	}

	// Mismatched CN vs device SAN URI refused.
	mismatch := makeTestCert(t, device1, []string{"urn:ruru:tenant:" + tenantA, "urn:ruru:device:" + device2}, false, true)
	if _, err := ExtractCertIdentity(mismatch); !errors.Is(err, ErrCertIdentityInvalid) {
		t.Fatalf("mismatched CN/URI should fail: %v", err)
	}

	// Multi-tenant certificate refused.
	multiTenant := makeTestCert(t, device1, []string{"urn:ruru:tenant:" + tenantA, "urn:ruru:tenant:" + tenantB}, false, true)
	if _, err := ExtractCertIdentity(multiTenant); !errors.Is(err, ErrCertIdentityInvalid) {
		t.Fatalf("multi-tenant cert should fail: %v", err)
	}

	// Missing tenant URI refused.
	noTenant := makeTestCert(t, device1, nil, false, true)
	if _, err := ExtractCertIdentity(noTenant); !errors.Is(err, ErrCertIdentityInvalid) {
		t.Fatalf("missing tenant cert should fail: %v", err)
	}

	// CA cert refused.
	caCert := makeTestCert(t, device1, []string{"urn:ruru:tenant:" + tenantA}, true, true)
	if _, err := ExtractCertIdentity(caCert); !errors.Is(err, ErrCertIdentityInvalid) {
		t.Fatalf("CA cert should fail: %v", err)
	}

	// Missing ClientAuth EKU refused.
	noEKU := makeTestCert(t, device1, []string{"urn:ruru:tenant:" + tenantA}, false, false)
	if _, err := ExtractCertIdentity(noEKU); !errors.Is(err, ErrCertIdentityInvalid) {
		t.Fatalf("cert without ClientAuth EKU should fail: %v", err)
	}

	// Unverified TLS ConnectionState refused; verified accepted.
	if _, err := ValidatePeerIdentity(&tls.ConnectionState{HandshakeComplete: true, PeerCertificates: []*x509.Certificate{good}}); !errors.Is(err, ErrCertMissing) {
		t.Fatalf("unverified chain should fail: %v", err)
	}
	if _, err := ValidatePeerIdentity(&tls.ConnectionState{
		HandshakeComplete: true,
		PeerCertificates:  []*x509.Certificate{good},
		VerifiedChains:    [][]*x509.Certificate{{good}},
	}); err != nil {
		t.Fatalf("verified mTLS state failed: %v", err)
	}
}

type fakeBatchWriter struct {
	mu      stdsync.Mutex
	batches [][]Heartbeat
	fail    bool
}

func (f *fakeBatchWriter) WriteHeartbeatBatch(_ context.Context, batch []Heartbeat) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.fail {
		return errors.New("db unavailable")
	}
	cp := append([]Heartbeat(nil), batch...)
	f.batches = append(f.batches, cp)
	return nil
}

func TestHeartbeatStoreBatchedWritesAndJitter(t *testing.T) {
	t.Parallel()

	// Verify 20% crypto-random jitter bounds across 500 samples.
	base := 5 * time.Minute
	minBound := time.Duration(float64(base) * 0.80)
	maxBound := time.Duration(float64(base) * 1.20)
	seenDifferent := false
	first := NextJitteredInterval(base, 0.20)
	for i := 0; i < 500; i++ {
		d := NextJitteredInterval(base, 0.20)
		if d < minBound || d > maxBound {
			t.Fatalf("jittered duration %v outside [%v, %v]", d, minBound, maxBound)
		}
		if d != first {
			seenDifferent = true
		}
	}
	if !seenDifferent {
		t.Fatal("jitter produced identical intervals across 500 draws")
	}

	writer := &fakeBatchWriter{}
	store := NewHeartbeatStore(writer, HeartbeatConfig{
		FlushInterval: 5 * time.Minute,
		MaxBatchSize:  2,
	})

	tenantA := "11111111-1111-1111-1111-111111111111"
	tenantB := "22222222-2222-2222-2222-222222222222"
	for i := 1; i <= 5; i++ {
		dev := fmt.Sprintf("00000000-0000-0000-0000-%012d", i)
		if err := store.Record(Heartbeat{TenantID: tenantA, DeviceID: dev, PostureScore: 80 + i}); err != nil {
			t.Fatalf("Record %d: %v", i, err)
		}
	}
	// Hot path performs 0 DB writes.
	if len(writer.batches) != 0 || store.DirtyCount() != 5 {
		t.Fatalf("expected 0 DB writes and 5 dirty before flush, got batches=%d dirty=%d", len(writer.batches), store.DirtyCount())
	}
	// Cross-tenant Get must return false.
	if _, ok := store.Get(tenantB, "00000000-0000-0000-0000-000000000001"); ok {
		t.Fatal("cross-tenant HeartbeatStore.Get succeeded")
	}

	// Failed DB write restores dirty set so no updates are lost.
	writer.fail = true
	if _, err := store.FlushNow(context.Background()); err == nil {
		t.Fatal("expected flush error when DB unavailable")
	}
	if store.DirtyCount() != 5 {
		t.Fatalf("dirty count after failed flush=%d, want 5", store.DirtyCount())
	}

	// Successful flush chunks 5 devices into 3 batches (2 + 2 + 1).
	writer.fail = false
	n, err := store.FlushNow(context.Background())
	if err != nil || n != 5 || store.DirtyCount() != 0 || len(writer.batches) != 3 {
		t.Fatalf("FlushNow got n=%d err=%v dirty=%d batches=%d", n, err, store.DirtyCount(), len(writer.batches))
	}
}

func TestStreamLimiterPerCertAndHTTP2Hardening(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 1, 15, 0, 0, 0, time.UTC)
	lim := NewStreamLimiter(AgentLimitsConfig{
		MaxConcurrentStreamsPerCert: 1,
		MaxFramesPerMinute:          2,
		MaxFrameBytes:               1024,
		Now:                         func() time.Time { return now },
	})
	id := DeviceIdentity{
		TenantID: "11111111-1111-1111-1111-111111111111",
		DeviceID: "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
	}

	release, err := lim.AcquireStream(id)
	if err != nil {
		t.Fatalf("first AcquireStream: %v", err)
	}
	if _, err := lim.AcquireStream(id); !errors.Is(err, ErrStreamLimitExceeded) {
		t.Fatalf("second concurrent stream should fail: %v", err)
	}
	if err := lim.AllowFrame(id, 2048); !errors.Is(err, ErrFrameTooLarge) {
		t.Fatalf("oversized frame should fail: %v", err)
	}
	if err := lim.AllowFrame(id, 128); err != nil {
		t.Fatalf("frame 1: %v", err)
	}
	if err := lim.AllowFrame(id, 128); err != nil {
		t.Fatalf("frame 2: %v", err)
	}
	if err := lim.AllowFrame(id, 128); !errors.Is(err, ErrRateLimitExceeded) {
		t.Fatalf("frame 3 should be rate limited: %v", err)
	}
	now = now.Add(time.Minute + time.Second)
	if err := lim.AllowFrame(id, 128); err != nil {
		t.Fatalf("frame after window reset should succeed: %v", err)
	}

	release()
	release() // idempotent
	if lim.ActiveStreams() != 0 {
		t.Fatalf("ActiveStreams=%d after release, want 0", lim.ActiveStreams())
	}

	srv := &http.Server{}
	HardenAgentHTTPServer(srv, &tls.Config{})
	if srv.HTTP2 == nil || srv.HTTP2.MaxConcurrentStreams != 4 || srv.TLSConfig.MinVersion != tls.VersionTLS13 || srv.TLSConfig.ClientAuth != tls.RequireAndVerifyClientCert {
		t.Fatalf("HardenAgentHTTPServer did not apply expected HTTP/2 + TLS 1.3 mTLS config")
	}
}

type fakeAuthorizer struct {
	mu      stdsync.RWMutex
	allowed map[string]map[string]bool // adminID -> tenantID -> allowed
}

func (a *fakeAuthorizer) CanAccessTenant(_ context.Context, adminID, tenantID string) (bool, error) {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.allowed[adminID][tenantID], nil
}

func (a *fakeAuthorizer) Set(adminID, tenantID string, ok bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.allowed == nil {
		a.allowed = make(map[string]map[string]bool)
	}
	if a.allowed[adminID] == nil {
		a.allowed[adminID] = make(map[string]bool)
	}
	a.allowed[adminID][tenantID] = ok
}

func TestEventHubTenantIsolationAndLiveRevocation(t *testing.T) {
	t.Parallel()

	tenantA := "11111111-1111-1111-1111-111111111111"
	tenantB := "22222222-2222-2222-2222-222222222222"

	auth := &fakeAuthorizer{}
	auth.Set("admin-a", tenantA, true)
	auth.Set("admin-b", tenantB, true)

	now := time.Date(2026, 12, 1, 16, 0, 0, 0, time.UTC)
	hub := NewEventHub(auth, 30*time.Second)
	hub.now = func() time.Time { return now }

	// admin-a cannot subscribe to tenant-b.
	if _, _, err := hub.Subscribe(context.Background(), "admin-a", tenantB, "*", 8); !errors.Is(err, ErrTenantForbidden) {
		t.Fatalf("expected ErrTenantForbidden for cross-tenant subscribe, got %v", err)
	}

	chA, unsubA, err := hub.Subscribe(context.Background(), "admin-a", tenantA, "*", 8)
	if err != nil {
		t.Fatalf("subscribe admin-a: %v", err)
	}
	defer unsubA()

	// Event for tenantB MUST NOT reach admin-a.
	if err := hub.Publish(context.Background(), Event{TenantID: tenantB, Topic: "alert.new", Payload: json.RawMessage(`{"x":1}`)}); err != nil {
		t.Fatalf("publish tenantB: %v", err)
	}
	select {
	case ev := <-chA:
		t.Fatalf("CROSS-TENANT LEAK: admin-a received event for %s", ev.TenantID)
	default:
	}

	// Event for tenantA reaches admin-a.
	if err := hub.Publish(context.Background(), Event{TenantID: tenantA, Topic: "alert.new", Payload: json.RawMessage(`{"ok":true}`)}); err != nil {
		t.Fatalf("publish tenantA: %v", err)
	}
	select {
	case ev := <-chA:
		if ev.TenantID != tenantA {
			t.Fatalf("unexpected tenant %s", ev.TenantID)
		}
	case <-time.After(time.Second):
		t.Fatal("admin-a did not receive tenantA event")
	}

	// Revoke admin-a in DB; once recheck window elapses, next Publish MUST evict admin-a without delivering!
	auth.Set("admin-a", tenantA, false)
	now = now.Add(31 * time.Second)
	if err := hub.Publish(context.Background(), Event{TenantID: tenantA, Topic: "alert.new", Payload: json.RawMessage(`{"secret":true}`)}); err != nil {
		t.Fatalf("publish after revoke: %v", err)
	}
	if ev, open := <-chA; open {
		t.Fatalf("revoked admin-a received event after DB revocation: %+v", ev)
	}
}

// TestLoad1000FakeAgentsNoCrossTenantLeak verifies the T-056 acceptance test:
// 1,000 concurrent fake agents across 10 tenants authenticate via distinct
// mTLS certificates, acquire per-cert HTTP/2 stream slots, record in-memory
// heartbeats, and emit live events while 10 tenant-scoped console subscribers
// verify 0 cross-tenant leaks and bounded batched DB persistence.
func TestLoad1000FakeAgentsNoCrossTenantLeak(t *testing.T) {
	const (
		numTenants      = 10
		agentsPerTenant = 100
		totalAgents     = numTenants * agentsPerTenant
	)

	tenants := make([]string, numTenants)
	auth := &fakeAuthorizer{}
	for ti := 0; ti < numTenants; ti++ {
		tid := fmt.Sprintf("10000000-0000-0000-0000-%012d", ti+1)
		tenants[ti] = tid
		auth.Set(fmt.Sprintf("admin-%d", ti), tid, true)
	}

	writer := &fakeBatchWriter{}
	hbStore := NewHeartbeatStore(writer, HeartbeatConfig{
		FlushInterval: 5 * time.Minute,
		MaxBatchSize:  250,
	})
	limiter := NewStreamLimiter(AgentLimitsConfig{
		MaxConcurrentStreamsPerCert: 1,
		MaxFramesPerMinute:          60,
		MaxFrameBytes:               64 << 10,
	})
	hub := NewEventHub(auth, time.Minute)

	// Start 10 tenant-scoped console subscribers (1 per tenant).
	var crossTenantLeaks atomic.Int64
	var receivedPerTenant [numTenants]atomic.Int64
	var subWG stdsync.WaitGroup
	unsubs := make([]func(), numTenants)

	for ti := 0; ti < numTenants; ti++ {
		tid := tenants[ti]
		ch, unsub, err := hub.Subscribe(context.Background(), fmt.Sprintf("admin-%d", ti), tid, "device.heartbeat", agentsPerTenant*2)
		if err != nil {
			t.Fatalf("subscribe tenant %d: %v", ti, err)
		}
		unsubs[ti] = unsub
		subWG.Add(1)
		go func(idx int, wantTenant string, events <-chan Event) {
			defer subWG.Done()
			for ev := range events {
				if ev.TenantID != wantTenant {
					crossTenantLeaks.Add(1)
				}
				receivedPerTenant[idx].Add(1)
			}
		}(ti, tid, ch)
	}

	// Pre-generate 1 template cert per tenant (reusing a single P-256 key so 1,000 certs
	// build in milliseconds while still exercising full X.509 ExtractCertIdentity!).
	privKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}

	certs := make([]*x509.Certificate, totalAgents)
	for ti := 0; ti < numTenants; ti++ {
		tid := tenants[ti]
		u, _ := url.Parse("urn:ruru:tenant:" + tid)
		for ai := 0; ai < agentsPerTenant; ai++ {
			idx := ti*agentsPerTenant + ai
			did := fmt.Sprintf("20000000-%04x-0000-0000-%012d", ti+1, ai+1)
			tmpl := &x509.Certificate{
				SerialNumber: big.NewInt(int64(idx + 1)),
				Subject:      pkix.Name{CommonName: did},
				NotBefore:    time.Now().Add(-time.Hour),
				NotAfter:     time.Now().Add(24 * time.Hour),
				ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
				URIs:         []*url.URL{u},
			}
			der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &privKey.PublicKey, privKey)
			if err != nil {
				t.Fatalf("CreateCertificate %d: %v", idx, err)
			}
			cert, err := x509.ParseCertificate(der)
			if err != nil {
				t.Fatalf("ParseCertificate %d: %v", idx, err)
			}
			certs[idx] = cert
		}
	}

	// Fan out all 1,000 fake agents concurrently.
	var agentErrs atomic.Int64
	var wg stdsync.WaitGroup
	wg.Add(totalAgents)
	for i := 0; i < totalAgents; i++ {
		cert := certs[i]
		go func(c *x509.Certificate) {
			defer wg.Done()
			id, err := ExtractCertIdentity(c)
			if err != nil {
				agentErrs.Add(1)
				return
			}
			release, err := limiter.AcquireStream(id)
			if err != nil {
				agentErrs.Add(1)
				return
			}
			defer release()

			if err := limiter.AllowFrame(id, 256); err != nil {
				agentErrs.Add(1)
				return
			}
			if err := hbStore.Record(Heartbeat{
				TenantID:     id.TenantID,
				DeviceID:     id.DeviceID,
				AgentVersion: "0.1.0",
				PostureScore: 85,
			}); err != nil {
				agentErrs.Add(1)
				return
			}
			if err := hub.Publish(context.Background(), Event{
				TenantID: id.TenantID,
				Topic:    "device.heartbeat",
				DeviceID: id.DeviceID,
				Payload:  json.RawMessage(`{"score":85}`),
			}); err != nil {
				agentErrs.Add(1)
				return
			}
		}(cert)
	}
	wg.Wait()

	for _, unsub := range unsubs {
		unsub()
	}
	subWG.Wait()

	if agentErrs.Load() != 0 {
		t.Fatalf("encountered %d agent sync errors", agentErrs.Load())
	}
	if crossTenantLeaks.Load() != 0 {
		t.Fatalf("SECURITY FAILURE: %d cross-tenant events leaked", crossTenantLeaks.Load())
	}
	for ti := 0; ti < numTenants; ti++ {
		if got := receivedPerTenant[ti].Load(); got != agentsPerTenant {
			t.Fatalf("tenant %d received %d events, want %d", ti, got, agentsPerTenant)
		}
		if list := hbStore.ListByTenant(tenants[ti]); len(list) != agentsPerTenant {
			t.Fatalf("tenant %d heartbeat list len=%d, want %d", ti, len(list), agentsPerTenant)
		}
	}
	if hbStore.Count() != totalAgents {
		t.Fatalf("HeartbeatStore.Count()=%d, want %d", hbStore.Count(), totalAgents)
	}
	if limiter.ActiveStreams() != 0 {
		t.Fatalf("StreamLimiter.ActiveStreams()=%d after load test, want 0", limiter.ActiveStreams())
	}

	// Single batched flush persists all 1,000 heartbeats in 4 chunks of 250 (never 1,000 DB writes).
	flushed, err := hbStore.FlushNow(context.Background())
	if err != nil || flushed != totalAgents || len(writer.batches) != 4 {
		t.Fatalf("batched flush got flushed=%d err=%v batches=%d (want 1000, nil, 4)", flushed, err, len(writer.batches))
	}
}
