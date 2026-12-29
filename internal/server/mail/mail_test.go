// SPDX-License-Identifier: AGPL-3.0-only
package mail

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"net"
	"strings"
	"testing"
	"time"
)

func TestSanitizeHeaderAndBuildMIMEPreventsHeaderInjection(t *testing.T) {
	t.Parallel()

	raw, err := BuildMIME("Ruru\r\nBcc: evil@attacker.example", "alerts@msp.co.nz", Message{
		To:      "client@company.co.nz",
		Subject: "Alert on PC-01\r\nX-Injected: yes",
		Text:    "Short summary",
	})
	if err != nil {
		t.Fatalf("BuildMIME: %v", err)
	}
	msg := string(raw)
	headerBlock := strings.SplitN(msg, "\r\n\r\n", 2)[0]
	for _, line := range strings.Split(headerBlock, "\r\n") {
		lower := strings.ToLower(line)
		if strings.HasPrefix(lower, "bcc:") || strings.HasPrefix(lower, "x-injected:") {
			t.Fatalf("SMTP header injection succeeded: %q", line)
		}
	}

	if _, err := ValidateAddress("victim@example.com\r\nBcc: evil@example.com"); !errors.Is(err, ErrInvalidAddress) {
		t.Fatalf("CRLF in address should fail: %v", err)
	}

	// Per-Client display name and Reply-To render cleanly while CRLF in Reply-To is rejected.
	withReply, err := BuildMIME("Acme IT for ClientCo", "alerts@msp.co.nz", Message{
		To:      "owner@clientco.co.nz",
		ReplyTo: "helpdesk@msp.co.nz",
		Subject: "Weekly security summary",
		Text:    "All checks current.",
	})
	if err != nil {
		t.Fatalf("BuildMIME with Reply-To: %v", err)
	}
	withReplyStr := string(withReply)
	if !strings.Contains(withReplyStr, "Reply-To: helpdesk@msp.co.nz\r\n") || !strings.Contains(withReplyStr, "Acme IT for ClientCo") {
		t.Fatalf("expected Reply-To and Client display name in headers, got:\n%s", withReplyStr)
	}
	if _, err := BuildMIME("Acme IT", "alerts@msp.co.nz", Message{
		To:      "owner@clientco.co.nz",
		ReplyTo: "helpdesk@msp.co.nz\r\nBcc: attacker@evil.example",
		Subject: "Test",
		Text:    "Body",
	}); err == nil {
		t.Fatal("expected CRLF in ReplyTo to fail")
	}
}

func TestSendRefusesPlaintextSMTPWithoutSTARTTLS(t *testing.T) {
	t.Parallel()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer func() { _ = ln.Close() }()

	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		_, _ = conn.Write([]byte("220 plain.local ESMTP\r\n"))
		sc := bufio.NewScanner(conn)
		for sc.Scan() {
			line := sc.Text()
			if strings.HasPrefix(strings.ToUpper(line), "EHLO") {
				_, _ = conn.Write([]byte("250-plain.local\r\n250 AUTH PLAIN\r\n"))
			} else if strings.HasPrefix(strings.ToUpper(line), "QUIT") {
				_, _ = conn.Write([]byte("221 Bye\r\n"))
				return
			}
		}
	}()

	_, portStr, _ := net.SplitHostPort(ln.Addr().String())
	var port int
	for _, ch := range portStr {
		port = port*10 + int(ch-'0')
	}

	err = Send(context.Background(), SMTPConfig{
		Host:        "127.0.0.1",
		Port:        port,
		TLSMode:     TLSModeSTARTTLS,
		Username:    "alerts@msp.co.nz",
		Password:    "secret",
		FromAddress: "alerts@msp.co.nz",
	}, Message{
		To:      "sam@home.nz",
		Subject: "Test",
		Text:    "Hello",
	})
	if !errors.Is(err, ErrTLSRequired) {
		t.Fatalf("plaintext SMTP without STARTTLS err=%v, want ErrTLSRequired", err)
	}
}

func TestSendImplicitTLSSucceedsAndDeliversMessage(t *testing.T) {
	t.Parallel()

	// Create ephemeral self-signed TLS server cert for 127.0.0.1.
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	cert, _ := x509.ParseCertificate(der)
	pool := x509.NewCertPool()
	pool.AddCert(cert)

	tlsSrvCfg := &tls.Config{
		MinVersion: tls.VersionTLS12,
		Certificates: []tls.Certificate{{
			Certificate: [][]byte{der},
			PrivateKey:  key,
		}},
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", tlsSrvCfg)
	if err != nil {
		t.Fatalf("tls.Listen: %v", err)
	}
	defer func() { _ = ln.Close() }()

	received := make(chan string, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		_, _ = conn.Write([]byte("220 ruru-smtp.local ESMTP\r\n"))
		sc := bufio.NewScanner(conn)
		var body strings.Builder
		inData := false
		for sc.Scan() {
			line := sc.Text()
			if inData {
				if line == "." {
					inData = false
					_, _ = conn.Write([]byte("250 OK\r\n"))
					received <- body.String()
					continue
				}
				body.WriteString(line + "\n")
				continue
			}
			upper := strings.ToUpper(line)
			switch {
			case strings.HasPrefix(upper, "EHLO"):
				_, _ = conn.Write([]byte("250-ruru-smtp.local\r\n250 AUTH PLAIN\r\n"))
			case strings.HasPrefix(upper, "AUTH"):
				_, _ = conn.Write([]byte("235 Authenticated\r\n"))
			case strings.HasPrefix(upper, "MAIL FROM"), strings.HasPrefix(upper, "RCPT TO"):
				_, _ = conn.Write([]byte("250 OK\r\n"))
			case upper == "DATA":
				inData = true
				_, _ = conn.Write([]byte("354 End data with <CR><LF>.<CR><LF>\r\n"))
			case strings.HasPrefix(upper, "QUIT"):
				_, _ = conn.Write([]byte("221 Bye\r\n"))
				return
			}
		}
	}()

	_, portStr, _ := net.SplitHostPort(ln.Addr().String())
	var port int
	for _, ch := range portStr {
		port = port*10 + int(ch-'0')
	}

	err = SendTestEmail(context.Background(), SMTPConfig{
		Host:        "127.0.0.1",
		Port:        port,
		TLSMode:     TLSModeImplicitTLS,
		Username:    "alerts@msp.co.nz",
		Password:    "app-password",
		FromName:    "Ruru Security",
		FromAddress: "alerts@msp.co.nz",
		TLSConfig:   &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12},
	}, "Sam Home Lab", "https://127.0.0.1:9443", "sam@home.nz")
	if err != nil {
		t.Fatalf("SendTestEmail over implicit TLS failed: %v", err)
	}

	select {
	case got := <-received:
		if !strings.Contains(got, "Subject: [Sam Home Lab] SMTP test email") || !strings.Contains(got, "https://127.0.0.1:9443") {
			t.Fatalf("unexpected delivered message:\n%s", got)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for delivered test email")
	}
}

func TestRenderClientReportEscapesHTMLAndIncludesSummary(t *testing.T) {
	t.Parallel()

	subj, text, html, err := RenderClientReport(ClientReportData{
		InstallationName:       "Sam MSP",
		ClientName:             `Acme <script>alert(1)</script> Ltd`,
		Period:                 PeriodWeekly,
		GeneratedAt:            time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC),
		ConsoleURL:             "https://127.0.0.1:9443",
		TotalDevices:           12,
		OnlineDevices:          11,
		AveragePostureScore:    88,
		DefenderProtectedCount: 12,
		PendingUpdatesCount:    3,
		CriticalAlerts:         0,
		HighAlerts:             1,
	})
	if err != nil {
		t.Fatalf("RenderClientReport: %v", err)
	}
	if !strings.Contains(subj, "Weekly Security Report") || !strings.Contains(subj, "88/100") {
		t.Fatalf("unexpected subject: %q", subj)
	}
	if !strings.Contains(text, "11 online / 12 total") {
		t.Fatalf("unexpected plain text:\n%s", text)
	}
	if strings.Contains(html, "<script>") || !strings.Contains(html, "&lt;script&gt;") {
		t.Fatalf("HTML report did not escape script tag:\n%s", html)
	}
}
