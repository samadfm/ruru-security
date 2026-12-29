// SPDX-License-Identifier: AGPL-3.0-only

// Package remote holds the agent side of attended remote access: the stable
// 9 digit Remote ID and the one time password the person at the computer reads
// out to the technician (design B-100).
package remote

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"sync"
	"time"
)

const (
	// OTPValidity is how long a one time password stays usable.
	OTPValidity = 10 * time.Minute
	// MaxWrongGuesses is how many wrong guesses destroy a one time password.
	MaxWrongGuesses = 5
	otpDigits       = 6
)

// ErrShortSecret is returned when the device secret is too short to derive an ID.
var ErrShortSecret = errors.New("remote: device secret must be at least 16 bytes")

// RemoteID derives the stable 9 digit Remote ID of a device from its device id
// and a device secret. The same inputs always give the same ID. The result is
// formatted as three groups of three digits, for example 123 456 789.
func RemoteID(deviceID string, secret []byte) (string, error) {
	if len(secret) < 16 {
		return "", ErrShortSecret
	}
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte("ruru-remote-id-v1:"))
	mac.Write([]byte(deviceID))
	sum := mac.Sum(nil)
	n := binary.BigEndian.Uint64(sum[:8]) % 1_000_000_000
	return fmt.Sprintf("%03d %03d %03d", n/1_000_000, (n/1_000)%1_000, n%1_000), nil
}

// NewOneTimePassword returns a 6 digit one time password, formatted as 3 plus
// 3 digits, using rejection sampling so there is no modulo bias. A nil reader
// means crypto/rand.
func NewOneTimePassword(r io.Reader) (string, error) {
	if r == nil {
		r = rand.Reader
	}
	// 1_000_000 values; reject 32 bit values above the largest multiple.
	const limit = (uint32(1<<32-1) / 1_000_000) * 1_000_000
	var buf [4]byte
	for i := 0; i < 64; i++ {
		if _, err := io.ReadFull(r, buf[:]); err != nil {
			return "", fmt.Errorf("remote: random source: %w", err)
		}
		v := binary.BigEndian.Uint32(buf[:])
		if v >= limit {
			continue
		}
		n := v % 1_000_000
		return fmt.Sprintf("%03d%03d", n/1_000, n%1_000), nil
	}
	return "", errors.New("remote: random source rejected too many samples")
}

// OTPHolder keeps at most one active one time password in memory.
type OTPHolder struct {
	mu       sync.Mutex
	rand     io.Reader
	hash     [sha256.Size]byte
	active   bool
	expires  time.Time
	failures int
}

// NewOTPHolder returns a holder. A nil reader means crypto/rand.
func NewOTPHolder(r io.Reader) *OTPHolder { return &OTPHolder{rand: r} }

// Issue replaces any earlier password with a new one valid for OTPValidity.
func (h *OTPHolder) Issue(now time.Time) (string, error) {
	pw, err := NewOneTimePassword(h.rand)
	if err != nil {
		return "", err
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	h.hash = sha256.Sum256([]byte(pw))
	h.active = true
	h.expires = now.Add(OTPValidity)
	h.failures = 0
	return pw, nil
}

// Verify checks a guess. A correct guess consumes the password. After
// MaxWrongGuesses wrong guesses the password is destroyed.
func (h *OTPHolder) Verify(guess string, now time.Time) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	if !h.active {
		return false
	}
	if !now.Before(h.expires) {
		h.active = false
		return false
	}
	sum := sha256.Sum256([]byte(normalizeOTP(guess)))
	if subtle.ConstantTimeCompare(sum[:], h.hash[:]) != 1 {
		h.failures++
		if h.failures >= MaxWrongGuesses {
			h.active = false
		}
		return false
	}
	h.active = false
	return true
}

// normalizeOTP removes spaces and dashes so 123 456 and 123456 are the same.
func normalizeOTP(s string) string {
	out := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		if c := s[i]; c != ' ' && c != '-' {
			out = append(out, c)
		}
	}
	return string(out)
}
