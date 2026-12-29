// SPDX-License-Identifier: AGPL-3.0-only

package webguard

import (
	"errors"
	"fmt"
	"runtime"
	"testing"
)

func mustSet(t *testing.T, names ...string) *Set {
	t.Helper()
	set, err := NewSet(names)
	if err != nil {
		t.Fatal(err)
	}
	return set
}

func TestSetMatch(t *testing.T) {
	set := mustSet(t, "example.com", "other.test")
	tests := []struct {
		name string
		want bool
	}{
		{"example.com", true}, {"a.example.com", true}, {"a.b.example.com", true},
		{"badexample.com", false}, {"example.org", false}, {"other.test.", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := set.Match(tt.name)
			if err != nil {
				t.Fatal(err)
			}
			if got != tt.want {
				t.Fatalf("Match(%q) = %v, want %v", tt.name, got, tt.want)
			}
		})
	}
}

func TestShouldBlockAllowWins(t *testing.T) {
	allow := mustSet(t, "trusted.example.com")
	block := mustSet(t, "example.com")
	tests := []struct {
		name string
		want bool
	}{
		{"example.com", true}, {"evil.example.com", true},
		{"trusted.example.com", false}, {"child.trusted.example.com", false},
		{"badexample.com", false},
	}
	for _, tt := range tests {
		got, err := ShouldBlock(tt.name, []*Set{allow}, []*Set{block})
		if err != nil {
			t.Fatal(err)
		}
		if got != tt.want {
			t.Errorf("ShouldBlock(%q) = %v, want %v", tt.name, got, tt.want)
		}
	}
}

func TestSetRejectsInvalidNames(t *testing.T) {
	if _, err := NewSet([]string{"valid.example", "bad..example"}); err == nil {
		t.Fatal("expected invalid name error")
	}
}

func TestSetRejectsSingleLabelNames(t *testing.T) {
	for _, name := range []string{"com", "localhost"} {
		if _, err := NewSet([]string{name}); err == nil {
			t.Errorf("NewSet(%q) succeeded, want error", name)
		}
	}
}

func TestSetRetainedHeap50000Names(t *testing.T) {
	names := make([]string, 50000)
	for i := range names {
		names[i] = fmt.Sprintf("host-%d.example.test", i)
	}
	runtime.GC()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	set, err := NewSet(names)
	if err != nil {
		t.Fatal(err)
	}
	runtime.GC()
	runtime.ReadMemStats(&after)
	retained := after.HeapAlloc - before.HeapAlloc
	t.Logf("retained heap for 50000 names: %d bytes (%.2f MiB)", retained, float64(retained)/(1024*1024))
	runtime.KeepAlive(set)
	runtime.KeepAlive(names)
}

func TestShouldBlockInvalidNameFailsOpen(t *testing.T) {
	blocked, err := ShouldBlock("bad..example", nil, []*Set{mustSet(t, "example.com")})
	if !errors.Is(err, ErrInvalidName) {
		t.Fatalf("ShouldBlock error = %v, want ErrInvalidName", err)
	}
	if blocked {
		t.Fatal("ShouldBlock returned blocked=true for invalid name")
	}
}

// TestShouldBlockInvalidPrefixUnderBlockedSuffixFailsClosed verifies G5:
// names that Normalize rejects (such as wire-valid non-LDH labels) still match
// their valid suffix against the block sets and fail closed.
func TestShouldBlockInvalidPrefixUnderBlockedSuffixFailsClosed(t *testing.T) {
	block := mustSet(t, "blocked.example")
	allow := mustSet(t, "allowed.example")

	blockedCases := []string{
		"a!b.blocked.example",
		"A!B.SUB.BLOCKED.EXAMPLE.",
		"bad..blocked.example",
		"foo.a!b.blocked.example",
		"ü.blocked.example",
	}
	for _, name := range blockedCases {
		blocked, err := ShouldBlock(name, []*Set{allow}, []*Set{block})
		if err != nil {
			t.Errorf("ShouldBlock(%q) unexpected error: %v", name, err)
		}
		if !blocked {
			t.Errorf("ShouldBlock(%q) = false, want true (fail closed on blocked suffix)", name)
		}
	}

	// Unlisted invalid name still returns ErrInvalidName and blocked=false.
	blocked, err := ShouldBlock("a!b.unlisted.example", []*Set{allow}, []*Set{block})
	if !errors.Is(err, ErrInvalidName) || blocked {
		t.Fatalf("ShouldBlock(a!b.unlisted.example) = (%v, %v), want (false, ErrInvalidName)", blocked, err)
	}
}

// benchSink keeps benchmark results alive so the compiler cannot drop them.
var benchSink *Set

func BenchmarkSet50000RandomNames(b *testing.B) {
	names := make([]string, 50000)
	for i := range names {
		names[i] = fmt.Sprintf("host-%d.example.test", i)
	}
	var set *Set
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		benchSink, _ = NewSet(names)
	}
	b.StopTimer()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	set, _ = NewSet(names)
	runtime.ReadMemStats(&after)
	b.ReportMetric(float64(after.TotalAlloc-before.TotalAlloc), "heap-B")
	runtime.KeepAlive(set)
}
