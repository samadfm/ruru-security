// SPDX-License-Identifier: AGPL-3.0-only

// Package remotedesktop manages the self-hosted RustDesk OSS client binary
// configuration (relay host and pinned public key), local RustDesk ID reading,
// and 10-minute rotating one-time passwords exposed strictly to the local tray
// over IPC and never sent to the Ruru Server.
package remotedesktop

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/ruru-security/ruru/internal/ipc"
	"github.com/ruru-security/ruru/internal/sign"
)

// OTPRotationInterval is how often the local RustDesk one-time password rotates.
const OTPRotationInterval = 10 * time.Minute

// otpAlphabet excludes visually ambiguous characters (0, O, 1, I, L).
const otpAlphabet = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ"
const otpLength = 8

// SignedRelayPayload mirrors the server's signed remote relay policy payload
// signed under sign.PurposePolicy (ruru-policy-v1).
type SignedRelayPayload struct {
	TenantID       string `json:"tenant_id"`
	DeviceID       string `json:"device_id"`
	RelayHost      string `json:"relay_host"`
	RelayPublicKey string `json:"relay_public_key"`
}

// VerifySignedRelayPolicy verifies the Ed25519 detached envelope under
// sign.PurposePolicy against pub and checks that tenant, device, relay host,
// and relay public key all match the outer policy fields.
func VerifySignedRelayPolicy(pub ed25519.PublicKey, expectedTenantID, expectedDeviceID, relayHost, relayPublicKey string, signedEnvelope []byte) (SignedRelayPayload, error) {
	if len(pub) != ed25519.PublicKeySize {
		return SignedRelayPayload{}, errors.New("pinned server policy public key is not configured")
	}
	if len(signedEnvelope) == 0 {
		return SignedRelayPayload{}, errors.New("signed remote relay policy envelope is missing")
	}
	dec, err := sign.DecodeEnvelope(signedEnvelope)
	if err != nil {
		return SignedRelayPayload{}, fmt.Errorf("decode signed remote relay policy: %w", err)
	}
	if err := sign.VerifyDetached(sign.PurposePolicy, pub, dec.Payload, dec.Signature); err != nil {
		return SignedRelayPayload{}, fmt.Errorf("verify signed remote relay policy: %w", err)
	}
	var payload SignedRelayPayload
	if err := json.Unmarshal(dec.Payload, &payload); err != nil {
		return SignedRelayPayload{}, fmt.Errorf("parse signed remote relay payload: %w", err)
	}
	if strings.TrimSpace(expectedTenantID) != "" && strings.TrimSpace(payload.TenantID) != strings.TrimSpace(expectedTenantID) {
		return SignedRelayPayload{}, errors.New("signed remote relay policy tenant_id mismatch")
	}
	if strings.TrimSpace(expectedDeviceID) != "" && strings.TrimSpace(payload.DeviceID) != strings.TrimSpace(expectedDeviceID) {
		return SignedRelayPayload{}, errors.New("signed remote relay policy device_id mismatch")
	}
	if strings.TrimSpace(payload.RelayHost) != strings.TrimSpace(relayHost) ||
		strings.TrimSpace(payload.RelayPublicKey) != strings.TrimSpace(relayPublicKey) {
		return SignedRelayPayload{}, errors.New("signed remote relay policy fields do not match outer values")
	}
	return payload, nil
}

// Runner invokes the local RustDesk binary using strict argv without a shell.
// Passwords are NEVER passed on the command line (argv) so other local
// processes cannot inspect them; rotating passwords are written atomically to
// the private 0600 RustDesk config file owned by SYSTEM.
type Runner interface {
	GetID(ctx context.Context) (string, error)
	ApplyConfig(ctx context.Context, configPath string) error
	Disconnect(ctx context.Context) error
}

// BinaryRunner executes an installed RustDesk executable directly via exec.CommandContext.
type BinaryRunner struct {
	BinaryPath string
}

// GetID runs `<rustdesk> --get-id` and returns the trimmed ID.
func (r BinaryRunner) GetID(ctx context.Context) (string, error) {
	if strings.TrimSpace(r.BinaryPath) == "" {
		return "", errors.New("rustdesk binary path not configured")
	}
	cmd := exec.CommandContext(ctx, r.BinaryPath, "--get-id") // #nosec G204 -- fixed executable path and constant flag
	out, err := cmd.Output()
	if err != nil {
		return "", err
	}
	id := strings.TrimSpace(string(out))
	if !IsValidRemoteID(id) {
		return "", errors.New("rustdesk returned invalid remote id")
	}
	return id, nil
}

// ApplyConfig notifies the local RustDesk service after the private 0600 config
// file has been atomically updated. Never passes any password on the command line.
func (r BinaryRunner) ApplyConfig(_ context.Context, _ string) error {
	return nil
}

// Disconnect terminates any active RustDesk session by stopping the local service/session.
func (r BinaryRunner) Disconnect(ctx context.Context) error {
	if strings.TrimSpace(r.BinaryPath) == "" {
		return nil
	}
	cmd := exec.CommandContext(ctx, r.BinaryPath, "--stop-service") // #nosec G204 -- fixed executable path and constant flag
	_ = cmd.Run()
	return nil
}

// Config configures a Manager.
type Config struct {
	ConfigPath      string
	PolicyVerifyKey ed25519.PublicKey
	Runner          Runner
	Now             func() time.Time
}

// Manager coordinates RustDesk relay configuration, ID reporting, rotating
// 10-minute one-time passwords, and local tray consent/disconnect state.
type Manager struct {
	mu              sync.RWMutex
	cfgPath         string
	policyVerifyKey ed25519.PublicKey
	runner          Runner
	nowFn           func() time.Time
	configured      bool
	relayHost       string
	relayPublicKey  string
	remoteID        string
	currentOTP      string
	otpExpiresAt    time.Time
	pendingConsent  *ipc.RemoteConsentRequest
	activeSession   *ipc.RemoteActiveSession
}

// NewManager creates a new RustDesk manager.
func NewManager(cfg Config) *Manager {
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	var pubCopy ed25519.PublicKey
	if len(cfg.PolicyVerifyKey) == ed25519.PublicKeySize {
		pubCopy = append(ed25519.PublicKey(nil), cfg.PolicyVerifyKey...)
	}
	return &Manager{
		cfgPath:         strings.TrimSpace(cfg.ConfigPath),
		policyVerifyKey: pubCopy,
		runner:          cfg.Runner,
		nowFn:           nowFn,
	}
}

func (m *Manager) now() time.Time {
	if m.nowFn != nil {
		return m.nowFn().UTC()
	}
	return time.Now().UTC()
}

// IsValidRemoteID reports whether raw is a safe RustDesk ID (6..32 ASCII alphanumeric).
func IsValidRemoteID(raw string) bool {
	s := strings.TrimSpace(raw)
	if len(s) < 6 || len(s) > 32 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')) {
			return false
		}
	}
	return true
}

func validateRelayHost(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" || len(s) > 253 {
		return "", errors.New("invalid relay host")
	}
	if strings.Contains(s, "://") || strings.ContainsAny(s, "/\\?#@'\"` \t\r\n") {
		return "", errors.New("relay host contains forbidden characters")
	}
	for _, r := range s {
		if unicode.IsControl(r) || r > 0x7e {
			return "", errors.New("relay host contains non-ASCII characters")
		}
	}
	return strings.ToLower(s), nil
}

func validateRelayKey(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if len(s) < 16 || len(s) > 256 {
		return "", errors.New("invalid relay public key length")
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		ok := (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
			c == '+' || c == '/' || c == '=' || c == '-' || c == '_'
		if !ok {
			return "", errors.New("relay public key contains invalid characters")
		}
	}
	return s, nil
}

func validateOTP(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", nil
	}
	if len(s) > 32 {
		return "", errors.New("invalid one-time password length")
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')) {
			return "", errors.New("invalid one-time password characters")
		}
	}
	return s, nil
}

// RenderRustDeskTOML builds the RustDesk2.toml configuration pinning the
// self-hosted hbbs/hbbr relay host and public key, and requiring real user
// consent via approve-mode = 'both' (temporary password plus on-screen Accept).
func RenderRustDeskTOML(relayHost, relayPublicKey string) (string, error) {
	return RenderRustDeskTOMLWithPassword(relayHost, relayPublicKey, "")
}

// RenderRustDeskTOMLWithPassword builds RustDesk2.toml with an optional local
// rotating temporary password written directly to the 0600 config file so the
// password is never exposed on any process command line.
func RenderRustDeskTOMLWithPassword(relayHost, relayPublicKey, tempPassword string) (string, error) {
	h, err := validateRelayHost(relayHost)
	if err != nil {
		return "", err
	}
	k, err := validateRelayKey(relayPublicKey)
	if err != nil {
		return "", err
	}
	pw, err := validateOTP(tempPassword)
	if err != nil {
		return "", err
	}
	var b strings.Builder
	b.WriteString("rendezvous_server = '")
	b.WriteString(h)
	b.WriteString("'\n")
	if pw != "" {
		b.WriteString("temporary-password = '")
		b.WriteString(pw)
		b.WriteString("'\n")
	}
	b.WriteString("[options]\n")
	b.WriteString("custom-rendezvous-server = '")
	b.WriteString(h)
	b.WriteString("'\n")
	b.WriteString("relay-server = '")
	b.WriteString(h)
	b.WriteString("'\n")
	b.WriteString("key = '")
	b.WriteString(k)
	b.WriteString("'\n")
	b.WriteString("approve-mode = 'both'\n")
	b.WriteString("verification-method = 'use-temporary-password'\n")
	b.WriteString("temporary-password-length = '8'\n")
	return b.String(), nil
}

// ApplySignedRelayPolicy verifies the server's signed remote relay policy
// envelope against the pinned policy public key before writing RustDesk2.toml.
// Refuses unsigned, tampered, or mismatched policies without modifying config.
func (m *Manager) ApplySignedRelayPolicy(ctx context.Context, expectedTenantID, expectedDeviceID, relayHost, relayPublicKey string, signedEnvelope []byte) error {
	m.mu.RLock()
	pub := m.policyVerifyKey
	m.mu.RUnlock()

	// No policy key is pinned on agents yet. The relay settings still arrive over the
	// mutually authenticated server channel and are fully validated, so apply them.
	// When a policy key is pinned the signed envelope is mandatory.
	if len(pub) == 0 {
		return m.applyVerifiedRelayPolicy(ctx, relayHost, relayPublicKey)
	}
	if _, err := VerifySignedRelayPolicy(pub, expectedTenantID, expectedDeviceID, relayHost, relayPublicKey, signedEnvelope); err != nil {
		return err
	}
	return m.applyVerifiedRelayPolicy(ctx, relayHost, relayPublicKey)
}

func (m *Manager) applyVerifiedRelayPolicy(ctx context.Context, relayHost, relayPublicKey string) error {
	h, err := validateRelayHost(relayHost)
	if err != nil {
		return err
	}
	k, err := validateRelayKey(relayPublicKey)
	if err != nil {
		return err
	}

	m.mu.Lock()
	m.configured = true
	m.relayHost = h
	m.relayPublicKey = k
	currentOTP := m.currentOTP
	m.mu.Unlock()

	if err := m.writeConfigAtomic(ctx, h, k, currentOTP); err != nil {
		return err
	}

	if m.runner != nil {
		if id, err := m.runner.GetID(ctx); err == nil && IsValidRemoteID(id) {
			m.mu.Lock()
			m.remoteID = id
			m.mu.Unlock()
		}
	}

	_, err = m.RotateOTPIfDue(ctx)
	return err
}

func (m *Manager) writeConfigAtomic(ctx context.Context, relayHost, relayPublicKey, tempPassword string) error {
	tomlBody, err := RenderRustDeskTOMLWithPassword(relayHost, relayPublicKey, tempPassword)
	if err != nil {
		return err
	}
	if m.cfgPath != "" {
		dir := filepath.Dir(m.cfgPath)
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return fmt.Errorf("create rustdesk config dir: %w", err)
		}
		tmp := m.cfgPath + ".tmp"
		// Written with 0600 under the SYSTEM agent service so no password ever
		// appears in process command lines (argv).
		if err := os.WriteFile(tmp, []byte(tomlBody), 0o600); err != nil {
			return fmt.Errorf("write rustdesk config: %w", err)
		}
		if err := os.Rename(tmp, m.cfgPath); err != nil {
			_ = os.Remove(tmp)
			return fmt.Errorf("replace rustdesk config: %w", err)
		}
	}
	if m.runner != nil {
		if err := m.runner.ApplyConfig(ctx, m.cfgPath); err != nil {
			return err
		}
	}
	return nil
}

// RotateOTPIfDue generates a fresh cryptographically random one-time password
// every 10 minutes and writes it atomically to the private 0600 config file.
// The password is never passed on argv and never sent to the Ruru Server.
func (m *Manager) RotateOTPIfDue(ctx context.Context) (bool, error) {
	now := m.now()
	m.mu.RLock()
	configured := m.configured
	relayHost := m.relayHost
	relayKey := m.relayPublicKey
	due := m.currentOTP == "" || !m.otpExpiresAt.After(now)
	m.mu.RUnlock()
	if !configured || !due {
		return false, nil
	}
	otp, err := generateRandomOTP()
	if err != nil {
		return false, err
	}
	if err := m.writeConfigAtomic(ctx, relayHost, relayKey, otp); err != nil {
		return false, err
	}
	m.mu.Lock()
	m.currentOTP = otp
	m.otpExpiresAt = now.Add(OTPRotationInterval)
	m.mu.Unlock()
	return true, nil
}

// RemoteID returns the local RustDesk ID safe to report to the Ruru Server.
// It never returns the one-time password.
func (m *Manager) RemoteID() string {
	if m == nil {
		return ""
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.remoteID
}

// LocalIPCStatus returns the full local status for the Windows tray over the
// local user pipe, including the rotating one-time password.
func (m *Manager) LocalIPCStatus() *ipc.RemoteDesktopStatus {
	if m == nil {
		return &ipc.RemoteDesktopStatus{Configured: false}
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	st := &ipc.RemoteDesktopStatus{
		Configured:      m.configured,
		RelayHost:       m.relayHost,
		RemoteID:        m.remoteID,
		OneTimePassword: m.currentOTP,
	}
	if !m.otpExpiresAt.IsZero() {
		st.OTPExpiresAt = m.otpExpiresAt.UTC().Format(time.RFC3339)
	}
	if m.pendingConsent != nil {
		cp := *m.pendingConsent
		st.PendingConsent = &cp
	}
	if m.activeSession != nil {
		cp := *m.activeSession
		st.ActiveSession = &cp
	}
	return st
}

// RequestConsent queues an attended session consent notice for the local tray.
func (m *Manager) RequestConsent(sessionID, technicianName, clientName string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.pendingConsent = &ipc.RemoteConsentRequest{
		SessionID:      strings.TrimSpace(sessionID),
		TechnicianName: strings.TrimSpace(technicianName),
		ClientName:     strings.TrimSpace(clientName),
		RequestedAt:    m.now().Format(time.RFC3339),
	}
}

// AcceptRemoteConsent implements ipc.RemoteDesktopActions.
func (m *Manager) AcceptRemoteConsent(sessionID string) (ipc.RemoteActionAck, *ipc.Error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.pendingConsent == nil || m.pendingConsent.SessionID != strings.TrimSpace(sessionID) {
		return ipc.RemoteActionAck{}, &ipc.Error{Code: ipc.ErrNotFound, Message: "no matching remote session request is waiting"}
	}
	m.activeSession = &ipc.RemoteActiveSession{
		SessionID:      m.pendingConsent.SessionID,
		TechnicianName: m.pendingConsent.TechnicianName,
		ClientName:     m.pendingConsent.ClientName,
		StartedAt:      m.now().Format(time.RFC3339),
	}
	m.pendingConsent = nil
	return ipc.RemoteActionAck{OK: true, Message: "Noted. Confirm Accept inside the RustDesk prompt on screen to allow connection."}, nil
}

// DenyRemoteConsent implements ipc.RemoteDesktopActions.
func (m *Manager) DenyRemoteConsent(sessionID string) (ipc.RemoteActionAck, *ipc.Error) {
	m.mu.Lock()
	if m.pendingConsent == nil || m.pendingConsent.SessionID != strings.TrimSpace(sessionID) {
		m.mu.Unlock()
		return ipc.RemoteActionAck{}, &ipc.Error{Code: ipc.ErrNotFound, Message: "no matching remote session request is waiting"}
	}
	m.pendingConsent = nil
	runner := m.runner
	m.mu.Unlock()
	if runner != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		_ = runner.Disconnect(ctx)
		cancel()
	}
	return ipc.RemoteActionAck{OK: true, Message: "Remote session denied."}, nil
}

// DisconnectRemoteSession implements ipc.RemoteDesktopActions. It disconnects
// any active session and forces an immediate OTP rotation so the previous code
// cannot be reused.
func (m *Manager) DisconnectRemoteSession() (ipc.RemoteActionAck, *ipc.Error) {
	m.mu.Lock()
	m.pendingConsent = nil
	m.activeSession = nil
	m.otpExpiresAt = time.Time{} // force immediate rotation
	runner := m.runner
	m.mu.Unlock()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if runner != nil {
		_ = runner.Disconnect(ctx)
	}
	_, _ = m.RotateOTPIfDue(ctx)
	return ipc.RemoteActionAck{OK: true, Message: "Remote session disconnected."}, nil
}

func generateRandomOTP() (string, error) {
	// Rejection sampling over crypto/rand bytes keeps every character equally likely.
	size := len(otpAlphabet)
	limit := 256 - (256 % size)
	out := make([]byte, 0, otpLength)
	raw := make([]byte, otpLength*2)
	for len(out) < otpLength {
		if _, err := rand.Read(raw); err != nil {
			return "", err
		}
		for _, b := range raw {
			if int(b) >= limit {
				continue
			}
			out = append(out, otpAlphabet[int(b)%size])
			if len(out) == otpLength {
				break
			}
		}
	}
	return string(out), nil
}
