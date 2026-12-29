// SPDX-License-Identifier: AGPL-3.0-only
package setup

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type memStore struct {
	mu   sync.Mutex
	done bool
}

func (m *memStore) IsSetupDone(context.Context) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.done, nil
}

func (m *memStore) MarkSetupDone(context.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.done {
		return ErrSetupAlreadyCompleted
	}
	m.done = true
	return nil
}

func TestSetupGatePerSourceRateLimitNeverLocksOutOwner(t *testing.T) {
	t.Parallel()

	store := &memStore{}
	now := time.Date(2026, 12, 1, 21, 0, 0, 0, time.UTC)
	var banner bytes.Buffer
	bootstrapFile := filepath.Join(t.TempDir(), "setup-bootstrap.txt")

	wizardCalled := 0
	wizard := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		wizardCalled++
		w.WriteHeader(http.StatusOK)
	})

	gate, code, err := NewGate(context.Background(), store, wizard, Config{
		PrintWriter:       &banner,
		BootstrapFilePath: bootstrapFile,
		Now:               func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewGate: %v", err)
	}
	if code == "" || !strings.Contains(banner.String(), code) {
		t.Fatalf("expected bootstrap code printed to banner: code=%q banner=%q", code, banner.String())
	}
	fileBytes, err := os.ReadFile(bootstrapFile) // #nosec G304 -- test temp dir path.
	if err != nil || !strings.Contains(string(fileBytes), code) {
		t.Fatalf("bootstrap file missing code: err=%v content=%q", err, string(fileBytes))
	}

	handler := gate.Handler()

	// 1. Setup without bootstrap code MUST be refused (403).
	req := httptest.NewRequest(http.MethodPost, "/api/setup/v1/init", nil)
	req.RemoteAddr = "198.51.100.77:51000"
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden || wizardCalled != 0 {
		t.Fatalf("missing code: status=%d wizardCalled=%d", rec.Code, wizardCalled)
	}

	// 2. Attacker IP triggers 429 rate limit after DefaultMaxFailedAttempts wrong guesses.
	for i := 1; i < DefaultMaxFailedAttempts; i++ {
		r := httptest.NewRequest(http.MethodPost, "/api/setup/v1/init", nil)
		r.RemoteAddr = "198.51.100.77:51001"
		r.Header.Set(BootstrapHeaderName, "AAAAA-BBBBB-CCCCC-DDDDD-EEEEEE")
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		if w.Code != http.StatusForbidden {
			t.Fatalf("wrong code %d: status=%d want 403", i, w.Code)
		}
	}
	rAttackerBlocked := httptest.NewRequest(http.MethodPost, "/api/setup/v1/init", nil)
	rAttackerBlocked.RemoteAddr = "198.51.100.77:51002"
	rAttackerBlocked.Header.Set(BootstrapHeaderName, "BBBBB-CCCCC-DDDDD-EEEEE-FFFFFF")
	wAttackerBlocked := httptest.NewRecorder()
	handler.ServeHTTP(wAttackerBlocked, rAttackerBlocked)
	if wAttackerBlocked.Code != http.StatusTooManyRequests {
		t.Fatalf("attacker IP expected 429, got %d", wAttackerBlocked.Code)
	}

	// 3. IPv6 attacker rotating interface IDs inside the same /64 shares 1 bucket -> 429.
	for i := 0; i < DefaultMaxFailedAttempts; i++ {
		r := httptest.NewRequest(http.MethodPost, "/api/setup/v1/init", nil)
		r.RemoteAddr = "[2001:db8:abcd:1::" + string(rune('1'+i)) + "]:4444"
		r.Header.Set(BootstrapHeaderName, "AAAAA-BBBBB-CCCCC-DDDDD-EEEEEE")
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		if w.Code != http.StatusForbidden {
			t.Fatalf("IPv6 wrong code %d: status=%d want 403", i, w.Code)
		}
	}
	rV6Blocked := httptest.NewRequest(http.MethodPost, "/api/setup/v1/init", nil)
	rV6Blocked.RemoteAddr = "[2001:db8:abcd:1::9999]:4445"
	rV6Blocked.Header.Set(BootstrapHeaderName, "AAAAA-BBBBB-CCCCC-DDDDD-EEEEEE")
	wV6Blocked := httptest.NewRecorder()
	handler.ServeHTTP(wV6Blocked, rV6Blocked)
	if wV6Blocked.Code != http.StatusTooManyRequests {
		t.Fatalf("IPv6 /64 attacker expected 429, got %d", wV6Blocked.Code)
	}

	// 4. Owner from another address is NOT locked out and completes setup cleanly.
	rOwner := httptest.NewRequest(http.MethodPost, "/api/setup/v1/init", nil)
	rOwner.RemoteAddr = "192.168.1.50:52000"
	rOwner.Header.Set(BootstrapHeaderName, code)
	wOwner := httptest.NewRecorder()
	handler.ServeHTTP(wOwner, rOwner)
	if wOwner.Code != http.StatusOK || wizardCalled != 1 {
		t.Fatalf("Owner from clean IP failed: status=%d wizardCalled=%d", wOwner.Code, wizardCalled)
	}

	// 5. Even from the attacker's NAT IP, the exact valid 128-bit code is NEVER blocked by prior wrong guesses.
	if err := gate.Complete(context.Background(), "198.51.100.77:53000", code, func(context.Context) error { return nil }); err != nil {
		t.Fatalf("Complete with valid 128-bit code should never be DoS-blocked: %v", err)
	}
	if !gate.IsDone() {
		t.Fatal("expected gate.IsDone() == true")
	}
	if _, err := os.Stat(bootstrapFile); !os.IsNotExist(err) {
		t.Fatalf("bootstrap file must be deleted once setup completes: err=%v", err)
	}

	// 6. Any subsequent setup attempt returns 410 Gone.
	if err := gate.Complete(context.Background(), "192.168.1.50:52001", code, func(context.Context) error {
		t.Fatal("setupFn must never run a second time")
		return nil
	}); !errors.Is(err, ErrSetupAlreadyCompleted) {
		t.Fatalf("second Complete err=%v, want ErrSetupAlreadyCompleted", err)
	}
	rAfter := httptest.NewRequest(http.MethodPost, "/api/setup/v1/init", nil)
	rAfter.RemoteAddr = "192.168.1.50:52002"
	rAfter.Header.Set(BootstrapHeaderName, code)
	wAfter := httptest.NewRecorder()
	handler.ServeHTTP(wAfter, rAfter)
	if wAfter.Code != http.StatusGone {
		t.Fatalf("post-setup request status=%d, want 410 Gone", wAfter.Code)
	}

	// 7. Restarting Gate after setup_done=true prints NO code and stays 410 Gone.
	var restartBanner bytes.Buffer
	gate2, code2, err := NewGate(context.Background(), store, wizard, Config{PrintWriter: &restartBanner})
	if err != nil {
		t.Fatalf("NewGate restart: %v", err)
	}
	if code2 != "" || restartBanner.Len() != 0 || !gate2.IsDone() {
		t.Fatalf("restart after setup must not mint code: code2=%q done=%v", code2, gate2.IsDone())
	}
}

func TestSetupGateConcurrentCompleteRunsExactlyOnce(t *testing.T) {
	t.Parallel()

	store := &memStore{}
	gate, code, err := NewGate(context.Background(), store, nil, Config{})
	if err != nil {
		t.Fatalf("NewGate: %v", err)
	}

	var executions atomic.Int32
	var successes atomic.Int32
	var alreadyDone atomic.Int32

	const workers = 20
	var wg sync.WaitGroup
	wg.Add(workers)
	for i := 0; i < workers; i++ {
		go func() {
			defer wg.Done()
			err := gate.Complete(context.Background(), "127.0.0.1:1000", code, func(context.Context) error {
				executions.Add(1)
				time.Sleep(5 * time.Millisecond)
				return nil
			})
			switch {
			case err == nil:
				successes.Add(1)
			case errors.Is(err, ErrSetupAlreadyCompleted):
				alreadyDone.Add(1)
			default:
				t.Errorf("unexpected error: %v", err)
			}
		}()
	}
	wg.Wait()

	if executions.Load() != 1 || successes.Load() != 1 || alreadyDone.Load() != workers-1 {
		t.Fatalf("concurrent setup race: execs=%d successes=%d alreadyDone=%d",
			executions.Load(), successes.Load(), alreadyDone.Load())
	}
}

func TestSetupMigrationForbidsResettingSetupDone(t *testing.T) {
	t.Parallel()

	sqlPath := filepath.Join("..", "..", "..", "server", "migrations", "0003_setup_done_lock.sql")
	data, err := os.ReadFile(sqlPath) // #nosec G304 -- static repo-relative migration file.
	if err != nil {
		t.Fatalf("read migration: %v", err)
	}
	sql := string(data)
	for _, want := range []string{
		"BEFORE UPDATE OR DELETE ON installation",
		"IF OLD.setup_done AND NOT NEW.setup_done THEN",
		"ERRCODE = '42501'",
		"lock_timeout",
	} {
		if !strings.Contains(sql, want) {
			t.Errorf("0003_setup_done_lock.sql missing %q", want)
		}
	}
}
