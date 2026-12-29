// SPDX-License-Identifier: AGPL-3.0-only
package remote

import (
	"bytes"
	"regexp"
	"strings"
	"testing"
	"time"
)

var secret = []byte("0123456789abcdef-secret")

func TestRemoteIDStableAndShaped(t *testing.T) {
	a, err := RemoteID("dev-1", secret)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := RemoteID("dev-1", secret)
	c, _ := RemoteID("dev-2", secret)
	if a != b {
		t.Fatalf("not stable: %q %q", a, b)
	}
	if a == c {
		t.Fatal("different devices got the same ID")
	}
	if !regexp.MustCompile(`^\d{3} \d{3} \d{3}$`).MatchString(a) {
		t.Fatalf("bad shape %q", a)
	}
}

func TestRemoteIDShortSecret(t *testing.T) {
	if _, err := RemoteID("dev", []byte("short")); err == nil {
		t.Fatal("expected error for short secret")
	}
}

func TestOneTimePasswordShapeAndErrors(t *testing.T) {
	pw, err := NewOneTimePassword(nil)
	if err != nil || !regexp.MustCompile(`^\d{6}$`).MatchString(pw) {
		t.Fatalf("pw=%q err=%v", pw, err)
	}
	if _, err := NewOneTimePassword(bytes.NewReader([]byte{1, 2})); err == nil {
		t.Fatal("expected error on short reader")
	}
	// A reader that only gives biased high values is rejected, not wrapped.
	high := bytes.Repeat([]byte{0xff, 0xff, 0xff, 0xff}, 64)
	if _, err := NewOneTimePassword(bytes.NewReader(high)); err == nil {
		t.Fatal("expected rejection of out of range samples")
	}
}

func TestOneTimePasswordCoversDigits(t *testing.T) {
	seen := map[byte]bool{}
	for i := 0; i < 200; i++ {
		pw, err := NewOneTimePassword(nil)
		if err != nil {
			t.Fatal(err)
		}
		for j := 0; j < len(pw); j++ {
			seen[pw[j]] = true
		}
	}
	if len(seen) != 10 {
		t.Fatalf("only saw %d distinct digits", len(seen))
	}
}

func TestOTPHolderSingleUseExpiryAndLockout(t *testing.T) {
	now := time.Now()
	h := NewOTPHolder(nil)
	pw, _ := h.Issue(now)
	if h.Verify("000000"+"1", now) {
		t.Fatal("wrong password accepted")
	}
	spaced := pw[:3] + " " + pw[3:]
	if !h.Verify(spaced, now) {
		t.Fatal("correct password with space rejected")
	}
	if h.Verify(pw, now) {
		t.Fatal("password reused")
	}

	pw, _ = h.Issue(now)
	if h.Verify(pw, now.Add(OTPValidity)) {
		t.Fatal("expired password accepted")
	}

	pw, _ = h.Issue(now)
	wrong := "999999"
	if pw == wrong {
		wrong = "888888"
	}
	for i := 0; i < MaxWrongGuesses; i++ {
		if h.Verify(wrong, now) {
			t.Fatal("wrong guess accepted")
		}
	}
	if h.Verify(pw, now) {
		t.Fatal("correct password accepted after lockout")
	}
	if strings.Contains(pw, " ") {
		t.Fatal("issued password must not contain spaces")
	}
}
