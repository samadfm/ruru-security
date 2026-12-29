// SPDX-License-Identifier: AGPL-3.0-only
package auth

import (
	"bufio"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"golang.org/x/crypto/argon2"
)

// PasswordPepperPrefix marks Argon2id hashes whose input was pre-processed with
// HMAC-SHA256 using the server-side pepper derived from the master key file
// outside the database (docs/DELIVERY.md section 5, B-001).
const PasswordPepperPrefix = "ruru-p1$" // #nosec G101 -- PHC format version prefix, not a credential.

// Password policy and OWASP Argon2id parameters (ADR-032 A.3).
const (
	MinPasswordRunes = 12
	MaxPasswordBytes = 128

	argonTime    uint32 = 3
	argonMemory  uint32 = 64 * 1024 // 64 MiB
	argonThreads uint8  = 2
	argonKeyLen  uint32 = 32
	argonSaltLen        = 16

	// Hard upper bounds when parsing stored PHC hashes to prevent CPU/RAM DoS.
	maxArgonMemory  uint32 = 256 * 1024
	maxArgonTime    uint32 = 10
	maxArgonThreads uint8  = 8
)

// BreachedPasswordChecker checks candidate passwords offline against a local
// set of commonly leaked passwords (no outbound network calls).
type BreachedPasswordChecker struct {
	blocked map[string]struct{}
}

// NewDefaultBreachedChecker returns an offline checker pre-populated with
// high-frequency leaked >= 12-character passwords. Operators may load larger
// offline lists via LoadReader.
func NewDefaultBreachedChecker() *BreachedPasswordChecker {
	c := &BreachedPasswordChecker{
		blocked: make(map[string]struct{}, len(defaultBreachedPasswords)),
	}
	for _, p := range defaultBreachedPasswords {
		c.blocked[normalizePasswordForCheck(p)] = struct{}{}
	}
	return c
}

// LoadReader adds newline-delimited breached passwords from r.
func (c *BreachedPasswordChecker) LoadReader(r io.Reader) error {
	scanner := bufio.NewScanner(r)
	for scanner.Scan() {
		line := normalizePasswordForCheck(scanner.Text())
		if line != "" {
			c.blocked[line] = struct{}{}
		}
	}
	return scanner.Err()
}

// IsBreached reports whether candidate matches the offline breached list.
func (c *BreachedPasswordChecker) IsBreached(candidate string) bool {
	if c == nil {
		return false
	}
	_, found := c.blocked[normalizePasswordForCheck(candidate)]
	return found
}

func normalizePasswordForCheck(p string) string {
	return strings.ToLower(strings.TrimSpace(p))
}

// ValidateAndHashPassword enforces length (>= 12 runes, <= 128 bytes) and
// offline breached-password checks, then hashes password with Argon2id.
func ValidateAndHashPassword(password string, checker *BreachedPasswordChecker) (string, error) {
	return ValidateAndHashPasswordWithPepperAndPwned(password, nil, checker, nil)
}

// ValidateAndHashPasswordWithPwned validates password policy, checks both the
// offline breached list and the pwned password checker (online/offline), then
// hashes password with Argon2id.
func ValidateAndHashPasswordWithPwned(password string, checker *BreachedPasswordChecker, pwned PwnedPasswordCheckerInterface) (string, error) {
	return ValidateAndHashPasswordWithPepperAndPwned(password, nil, checker, pwned)
}

// ValidateAndHashPasswordWithPepper validates password policy and hashes
// password with Argon2id. When pepper is non-empty (derived from the master key
// file outside the DB), the password is HMAC-SHA256 peppered prior to Argon2id
// and prefixed with PasswordPepperPrefix so a stolen DB alone cannot be cracked.
func ValidateAndHashPasswordWithPepper(password string, pepper []byte, checker *BreachedPasswordChecker) (string, error) {
	return ValidateAndHashPasswordWithPepperAndPwned(password, pepper, checker, nil)
}

// ValidateAndHashPasswordWithPepperAndPwned validates password policy and hashes
// password with Argon2id, checking both offline and pwned password checkers.
func ValidateAndHashPasswordWithPepperAndPwned(password string, pepper []byte, checker *BreachedPasswordChecker, pwned PwnedPasswordCheckerInterface) (string, error) {
	if len(password) > MaxPasswordBytes {
		return "", ErrPasswordTooLong
	}
	if utf8.RuneCountInString(password) < MinPasswordRunes {
		return "", ErrPasswordTooShort
	}
	if checker != nil && checker.IsBreached(password) {
		return "", ErrPasswordBreached
	}
	if pwned != nil {
		// Use a 5s timeout for pwned password check to prevent hangs.
		pwnedCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if pwned.IsBreached(pwnedCtx, password) {
			return "", ErrPasswordPwned
		}
	}

	salt := make([]byte, argonSaltLen)
	if _, err := rand.Read(salt); err != nil {
		return "", fmt.Errorf("auth: generate argon2 salt: %w", err)
	}
	input := []byte(password)
	prefix := ""
	if len(pepper) > 0 {
		input = applyPasswordPepper(password, pepper)
		prefix = PasswordPepperPrefix
	}
	// nosemgrep: ruru-go-weak-kdf - argonTime=3 and argonMemory=65536 are constants meeting minimum requirements
	hash := argon2.IDKey(input, salt, argonTime, argonMemory, argonThreads, argonKeyLen)
	return fmt.Sprintf("%s$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s",
		prefix,
		argon2.Version,
		argonMemory,
		argonTime,
		argonThreads,
		base64.RawStdEncoding.EncodeToString(salt),
		base64.RawStdEncoding.EncodeToString(hash),
	), nil
}

func applyPasswordPepper(password string, pepper []byte) []byte {
	mac := hmac.New(sha256.New, pepper)
	_, _ = mac.Write([]byte("ruru-pw-v1:"))
	_, _ = mac.Write([]byte(password))
	return mac.Sum(nil)
}

// VerifyPassword verifies password against a stored unpeppered Argon2id PHC
// string in constant time.
func VerifyPassword(password, encodedHash string) (bool, error) {
	ok, _, err := VerifyPasswordWithPepper(password, encodedHash, nil)
	return ok, err
}

// VerifyPasswordWithPepper verifies password against either a peppered
// (`ruru-p1$$argon2id$...`) or legacy unpeppered (`$argon2id$...`) Argon2id PHC
// hash. When a legacy hash verifies and pepper is non-empty, needsRehash is true
// so the caller immediately upgrades the stored hash on sign-in (B-001).
func VerifyPasswordWithPepper(password, encodedHash string, pepper []byte) (matched bool, needsRehash bool, err error) {
	if len(password) == 0 || len(password) > MaxPasswordBytes || encodedHash == "" {
		return false, false, nil
	}
	input := []byte(password)
	peppered := false
	rawHash := encodedHash
	if strings.HasPrefix(encodedHash, PasswordPepperPrefix) {
		if len(pepper) == 0 {
			return false, false, nil
		}
		peppered = true
		input = applyPasswordPepper(password, pepper)
		rawHash = strings.TrimPrefix(encodedHash, PasswordPepperPrefix)
	}
	parts := strings.Split(rawHash, "$")
	if len(parts) != 6 || parts[1] != "argon2id" {
		return false, false, fmt.Errorf("auth: invalid argon2id hash format")
	}
	if parts[2] != fmt.Sprintf("v=%d", argon2.Version) {
		return false, false, fmt.Errorf("auth: unsupported argon2 version %q", parts[2])
	}

	var mem, iter uint32
	var threads uint8
	for _, kv := range strings.Split(parts[3], ",") {
		pair := strings.SplitN(kv, "=", 2)
		if len(pair) != 2 {
			return false, false, fmt.Errorf("auth: malformed argon2 param %q", kv)
		}
		v, err := strconv.ParseUint(pair[1], 10, 32)
		if err != nil {
			return false, false, fmt.Errorf("auth: invalid argon2 param %q: %w", kv, err)
		}
		switch pair[0] {
		case "m":
			mem = uint32(v)
		case "t":
			iter = uint32(v)
		case "p":
			if v > uint64(maxArgonThreads) {
				return false, false, fmt.Errorf("auth: argon2 parallelism exceeds cap")
			}
			threads = uint8(v) // #nosec G115 -- bounded <= maxArgonThreads (8) above.
		}
	}
	if mem == 0 || mem > maxArgonMemory || iter == 0 || iter > maxArgonTime || threads == 0 {
		return false, false, fmt.Errorf("auth: argon2 parameters out of bounds")
	}

	salt, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil || len(salt) < 8 || len(salt) > 64 {
		return false, false, fmt.Errorf("auth: invalid argon2 salt")
	}
	want, err := base64.RawStdEncoding.DecodeString(parts[5])
	if err != nil || len(want) < 16 || len(want) > 64 {
		return false, false, fmt.Errorf("auth: invalid argon2 digest")
	}

	keyLen := uint32(len(want)) // #nosec G115 -- bounded [16, 64] above.
	// nosemgrep: ruru-go-weak-kdf - verifying against stored hash parameters; rehash triggered if below minimum
	got := argon2.IDKey(input, salt, iter, mem, threads, keyLen)
	ok := subtle.ConstantTimeCompare(got, want) == 1
	needsRehash = ok && ((len(pepper) > 0 && !peppered) || mem < argonMemory || iter < argonTime)
	return ok, needsRehash, nil
}

// Curated offline list of well-known leaked >= 12-character passwords.
var defaultBreachedPasswords = []string{
	"password1234",
	"password12345",
	"password1234!",
	"password123456",
	"123456789012",
	"1234567890123",
	"qwerty123456",
	"qwertyuiop12",
	"qwertyuiop123",
	"administrator",
	"administrator1",
	"admin1234567",
	"welcome12345",
	"welcome123456",
	"letmein12345",
	"correcthorsebatterystaple",
	"iloveyou1234",
	"changeme1234",
	"changeme1234!",
	"p@ssw0rd1234",
	"p@ssword1234",
	"summer2024!!",
	"winter2024!!",
	"spring2025!!",
	"autumn2025!!",
	"auckland1234",
	"newzealand12",
	"newzealand123",
	"security1234",
	"rurusecurity",
	"rurusecurity1",
	"000000000000",
	"111111111111",
	"aaaaaaaaaaaa",
}
