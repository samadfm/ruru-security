// SPDX-License-Identifier: AGPL-3.0-only
package mail

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/mail"
	"net/smtp"
	"strconv"
	"strings"
	"time"
)

// Supported mandatory TLS modes (plaintext is never permitted).
const (
	TLSModeSTARTTLS    = "starttls"
	TLSModeImplicitTLS = "implicit_tls"

	defaultDialTimeout = 15 * time.Second
)

// Sentinel errors returned by SMTP operations.
var (
	ErrTLSRequired    = errors.New("mail: SMTP server does not support mandatory TLS")
	ErrInvalidConfig  = errors.New("mail: invalid SMTP configuration")
	ErrInvalidAddress = errors.New("mail: invalid email address")
)

// SMTPConfig holds validated outbound SMTP transport settings.
type SMTPConfig struct {
	Host        string
	Port        int
	TLSMode     string // starttls or implicit_tls
	Username    string
	Password    string
	FromName    string
	FromAddress string
	// TLSConfig is optional (used in tests for custom CA roots; MinVersion is
	// always forced to TLS 1.2+ and InsecureSkipVerify is never set by default).
	TLSConfig *tls.Config
	Timeout   time.Duration
}

// Attachment represents an email attachment.
type Attachment struct {
	Filename    string
	ContentType string
	Data        []byte
}

// Message is a single outbound email carrying plain text, optional Reply-To, optional HTML, and optional attachments.
type Message struct {
	To          string
	ReplyTo     string
	Subject     string
	Text        string
	HTML        string
	Attachments []Attachment
}

// SanitizeHeader removes CR, LF, NUL, and all ASCII control characters from a
// header value to prevent SMTP header injection.
func SanitizeHeader(v string) string {
	var b strings.Builder
	b.Grow(len(v))
	for _, r := range v {
		if r == '\r' || r == '\n' || r < 0x20 || r == 0x7f {
			continue
		}
		b.WriteRune(r)
	}
	return strings.TrimSpace(b.String())
}

// ValidateAddress ensures raw is a clean single email address without CRLF.
func ValidateAddress(raw string) (string, error) {
	if strings.ContainsAny(raw, "\r\n\x00") {
		return "", ErrInvalidAddress
	}
	addr, err := mail.ParseAddress(strings.TrimSpace(raw))
	if err != nil || addr.Address == "" || !strings.Contains(addr.Address, "@") {
		return "", ErrInvalidAddress
	}
	return addr.Address, nil
}

// BuildMIME constructs an RFC 5322 email message with sanitized headers and
// optional multipart/alternative plain+HTML body, and optional attachments.
func BuildMIME(fromName, fromAddr string, msg Message) ([]byte, error) {
	cleanFrom, err := ValidateAddress(fromAddr)
	if err != nil {
		return nil, fmt.Errorf("from address: %w", err)
	}
	cleanTo, err := ValidateAddress(msg.To)
	if err != nil {
		return nil, fmt.Errorf("to address: %w", err)
	}
	cleanReplyTo := ""
	if strings.TrimSpace(msg.ReplyTo) != "" {
		cleanReplyTo, err = ValidateAddress(msg.ReplyTo)
		if err != nil {
			return nil, fmt.Errorf("reply-to address: %w", err)
		}
	}
	cleanName := SanitizeHeader(fromName)
	cleanSubject := SanitizeHeader(msg.Subject)
	if cleanSubject == "" {
		cleanSubject = "Ruru Security Notification"
	}

	fromHeader := cleanFrom
	if cleanName != "" {
		formatted := (&mail.Address{Name: cleanName, Address: cleanFrom}).String()
		fromHeader = SanitizeHeader(formatted)
	}

	var b strings.Builder
	b.WriteString("From: " + fromHeader + "\r\n")
	b.WriteString("To: " + cleanTo + "\r\n")
	if cleanReplyTo != "" {
		b.WriteString("Reply-To: " + cleanReplyTo + "\r\n")
	}
	b.WriteString("Subject: " + cleanSubject + "\r\n")
	b.WriteString("Date: " + time.Now().UTC().Format(time.RFC1123Z) + "\r\n")
	b.WriteString("MIME-Version: 1.0\r\n")

	hasAttachments := len(msg.Attachments) > 0
	hasHTML := strings.TrimSpace(msg.HTML) != ""

	if !hasHTML && !hasAttachments {
		b.WriteString("Content-Type: text/plain; charset=UTF-8\r\n\r\n")
		b.WriteString(normalizeBodyCRLF(msg.Text))
		return []byte(b.String()), nil
	}

	var randBuf [12]byte
	if _, err := rand.Read(randBuf[:]); err != nil {
		return nil, err
	}
	outerBoundary := "ruru-outer-" + hex.EncodeToString(randBuf[:])

	if hasAttachments {
		b.WriteString("Content-Type: multipart/mixed; boundary=\"" + outerBoundary + "\"\r\n\r\n")
	} else {
		b.WriteString("Content-Type: multipart/alternative; boundary=\"" + outerBoundary + "\"\r\n\r\n")
	}

	// Write the main body (text/HTML)
	if hasHTML {
		if _, err := rand.Read(randBuf[:]); err != nil {
			return nil, err
		}
		innerBoundary := "ruru-inner-" + hex.EncodeToString(randBuf[:])

		b.WriteString("--" + outerBoundary + "\r\n")
		b.WriteString("Content-Type: multipart/alternative; boundary=\"" + innerBoundary + "\"\r\n\r\n")

		b.WriteString("--" + innerBoundary + "\r\n")
		b.WriteString("Content-Type: text/plain; charset=UTF-8\r\n\r\n")
		b.WriteString(normalizeBodyCRLF(msg.Text) + "\r\n")
		b.WriteString("--" + innerBoundary + "\r\n")
		b.WriteString("Content-Type: text/html; charset=UTF-8\r\n\r\n")
		b.WriteString(normalizeBodyCRLF(msg.HTML) + "\r\n")
		b.WriteString("--" + innerBoundary + "--\r\n")
	} else {
		b.WriteString("--" + outerBoundary + "\r\n")
		b.WriteString("Content-Type: text/plain; charset=UTF-8\r\n\r\n")
		b.WriteString(normalizeBodyCRLF(msg.Text) + "\r\n")
	}

	// Write attachments
	for _, att := range msg.Attachments {
		b.WriteString("--" + outerBoundary + "\r\n")
		b.WriteString("Content-Type: " + att.ContentType + "; name=\"" + att.Filename + "\"\r\n")
		b.WriteString("Content-Transfer-Encoding: base64\r\n")
		b.WriteString("Content-Disposition: attachment; filename=\"" + att.Filename + "\"\r\n\r\n")
		b.WriteString(base64.StdEncoding.EncodeToString(att.Data) + "\r\n")
	}

	b.WriteString("--" + outerBoundary + "--\r\n")
	return []byte(b.String()), nil
}

// Send delivers msg over SMTP with mandatory TLS verification. Plaintext
// connections or servers lacking STARTTLS are always rejected.
func Send(ctx context.Context, cfg SMTPConfig, msg Message) error {
	host := SanitizeHeader(cfg.Host)
	if host == "" || cfg.Port < 1 || cfg.Port > 65535 {
		return ErrInvalidConfig
	}
	if cfg.TLSMode != TLSModeSTARTTLS && cfg.TLSMode != TLSModeImplicitTLS {
		return ErrTLSRequired
	}
	fromAddr, err := ValidateAddress(cfg.FromAddress)
	if err != nil {
		return fmt.Errorf("%w: invalid from_address", ErrInvalidConfig)
	}
	toAddr, err := ValidateAddress(msg.To)
	if err != nil {
		return err
	}

	rawMIME, err := BuildMIME(cfg.FromName, fromAddr, msg)
	if err != nil {
		return err
	}

	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = defaultDialTimeout
	}
	dialCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	tlsCfg := &tls.Config{
		ServerName: host,
		MinVersion: tls.VersionTLS12,
	}
	if cfg.TLSConfig != nil {
		tlsCfg = cfg.TLSConfig.Clone()
		if tlsCfg.ServerName == "" {
			tlsCfg.ServerName = host
		}
		if tlsCfg.MinVersion < tls.VersionTLS12 {
			tlsCfg.MinVersion = tls.VersionTLS12
		}
	}

	addr := net.JoinHostPort(host, strconv.Itoa(cfg.Port))
	var conn net.Conn
	if cfg.TLSMode == TLSModeImplicitTLS {
		d := &tls.Dialer{
			NetDialer: &net.Dialer{Timeout: timeout},
			Config:    tlsCfg,
		}
		conn, err = d.DialContext(dialCtx, "tcp", addr)
	} else {
		d := &net.Dialer{Timeout: timeout}
		conn, err = d.DialContext(dialCtx, "tcp", addr)
	}
	if err != nil {
		return fmt.Errorf("mail: connect %s: %w", addr, err)
	}
	if dl, ok := dialCtx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}

	client, err := smtp.NewClient(conn, host)
	if err != nil {
		_ = conn.Close()
		return fmt.Errorf("mail: smtp handshake: %w", err)
	}
	defer func() { _ = client.Close() }()

	if cfg.TLSMode == TLSModeSTARTTLS {
		supported, _ := client.Extension("STARTTLS")
		if !supported {
			return ErrTLSRequired
		}
		if err := client.StartTLS(tlsCfg); err != nil {
			return fmt.Errorf("mail: STARTTLS failed: %w", err)
		}
	}

	if cfg.Username != "" || cfg.Password != "" {
		auth := smtp.PlainAuth("", cfg.Username, cfg.Password, host)
		if err := client.Auth(auth); err != nil {
			return fmt.Errorf("mail: SMTP auth failed: %w", err)
		}
	}

	if err := client.Mail(fromAddr); err != nil {
		return fmt.Errorf("mail: MAIL FROM failed: %w", err)
	}
	if err := client.Rcpt(toAddr); err != nil {
		return fmt.Errorf("mail: RCPT TO failed: %w", err)
	}
	wc, err := client.Data()
	if err != nil {
		return fmt.Errorf("mail: DATA failed: %w", err)
	}
	if _, err := wc.Write(rawMIME); err != nil {
		_ = wc.Close()
		return fmt.Errorf("mail: write body failed: %w", err)
	}
	if err := wc.Close(); err != nil {
		return fmt.Errorf("mail: finalize body failed: %w", err)
	}
	return client.Quit()
}

// SendTestEmail delivers a short branded verification email (ADR-034 point 3).
func SendTestEmail(ctx context.Context, cfg SMTPConfig, installationName, consoleURL, toAddress string) error {
	cleanInstall := SanitizeHeader(installationName)
	if cleanInstall == "" {
		cleanInstall = "Ruru"
	}
	cleanURL := SanitizeHeader(consoleURL)
	text := fmt.Sprintf(
		"This is a test email from %s.\n\nOutbound SMTP with mandatory TLS is working.\nConsole: %s\n",
		cleanInstall, cleanURL,
	)
	return Send(ctx, cfg, Message{
		To:      toAddress,
		Subject: fmt.Sprintf("[%s] SMTP test email", cleanInstall),
		Text:    text,
	})
}

func normalizeBodyCRLF(s string) string {
	s = strings.ReplaceAll(s, "\r\n", "\n")
	s = strings.ReplaceAll(s, "\r", "\n")
	return strings.ReplaceAll(s, "\n", "\r\n")
}
