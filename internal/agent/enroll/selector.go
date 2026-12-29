// SPDX-License-Identifier: AGPL-3.0-only

package enroll

import (
	crand "crypto/rand"
	"encoding/binary"
	"sync"
	"time"
)

// Backoff limits per address.
const (
	MinBackoff = 1 * time.Second
	MaxBackoff = 5 * time.Minute
	jitterFrac = 0.2
)

// Selector chooses which Server address to try next. The last address that
// worked is tried first; the rest follow in configured order. An address that
// keeps failing waits with exponential backoff and 20 percent jitter, so a
// fleet never reconnects in lockstep.
type Selector struct {
	mu       sync.Mutex
	servers  []Server
	lastGood int
	state    []addrState
	now      func() time.Time
	jitter   func() float64 // returns a value in [-1, 1)
}

type addrState struct {
	failures  int
	notBefore time.Time
}

// NewSelector creates a Selector. lastGood is the remembered address (or the
// zero Server if none).
func NewSelector(servers []Server, lastGood Server) *Selector {
	s := &Selector{
		servers:  append([]Server(nil), servers...),
		lastGood: -1,
		state:    make([]addrState, len(servers)),
		now:      time.Now,
		jitter:   cryptoJitter,
	}
	for i, srv := range s.servers {
		if srv == lastGood {
			s.lastGood = i
		}
	}
	return s
}

// Next returns the address to try now, or ok=false and the time to wait
// until some address becomes available.
func (s *Selector) Next() (srv Server, ok bool, wait time.Duration) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	soonest := time.Duration(-1)
	for _, i := range s.orderLocked() {
		st := s.state[i]
		if !now.Before(st.notBefore) {
			return s.servers[i], true, 0
		}
		if d := st.notBefore.Sub(now); soonest < 0 || d < soonest {
			soonest = d
		}
	}
	return Server{}, false, soonest
}

func (s *Selector) orderLocked() []int {
	order := make([]int, 0, len(s.servers))
	if s.lastGood >= 0 {
		order = append(order, s.lastGood)
	}
	for i := range s.servers {
		if i != s.lastGood {
			order = append(order, i)
		}
	}
	return order
}

// Success records a working address; it becomes the first choice.
func (s *Selector) Success(srv Server) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if i := s.indexLocked(srv); i >= 0 {
		s.state[i] = addrState{}
		s.lastGood = i
	}
}

// Failure records a failed attempt and schedules the next try.
func (s *Selector) Failure(srv Server) {
	s.mu.Lock()
	defer s.mu.Unlock()
	i := s.indexLocked(srv)
	if i < 0 {
		return
	}
	st := &s.state[i]
	st.failures++
	d := MinBackoff
	for n := 1; n < st.failures && d < MaxBackoff; n++ {
		d *= 2
	}
	if d > MaxBackoff {
		d = MaxBackoff
	}
	d += time.Duration(float64(d) * jitterFrac * s.jitter())
	st.notBefore = s.now().Add(d)
	if i == s.lastGood && st.failures >= 3 {
		s.lastGood = -1 // stop preferring an address that keeps failing
	}
}

// Replace swaps in a new verified address list, keeping the last good
// address if it is still present.
func (s *Selector) Replace(servers []Server) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var keep Server
	if s.lastGood >= 0 {
		keep = s.servers[s.lastGood]
	}
	s.servers = append([]Server(nil), servers...)
	s.state = make([]addrState, len(servers))
	s.lastGood = s.indexLocked(keep)
}

// LastGood returns the address to remember on disk.
func (s *Selector) LastGood() (Server, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.lastGood < 0 {
		return Server{}, false
	}
	return s.servers[s.lastGood], true
}

func (s *Selector) indexLocked(srv Server) int {
	for i, x := range s.servers {
		if x == srv && srv.Host != "" {
			return i
		}
	}
	return -1
}

// cryptoJitter returns a uniform value in [-1, 1) using crypto/rand.
func cryptoJitter() float64 {
	var b [8]byte
	if _, err := crand.Read(b[:]); err != nil {
		return 0
	}
	u := float64(binary.BigEndian.Uint64(b[:])>>11) / float64(uint64(1)<<53)
	return u*2 - 1
}
