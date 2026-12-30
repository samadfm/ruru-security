// SPDX-License-Identifier: AGPL-3.0-only

// Package remotews provides a minimal RFC 6455 binary WebSocket implementation
// shared between the Ruru server relay and the Ruru endpoint agent.
// Frame payload contents are never logged.
package remotews

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/sha1" // #nosec G505 -- RFC 6455 section 1.3 mandates SHA-1 for Sec-WebSocket-Accept
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

const (
	wsGUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

	opContinuation = 0x0
	opText         = 0x1
	opBinary       = 0x2
	opClose        = 0x8
	opPing         = 0x9
	opPong         = 0xA

	CloseNormal           uint16 = 1000
	CloseGoingAway        uint16 = 1001
	CloseProtocolError    uint16 = 1002
	CloseUnsupportedData  uint16 = 1003
	ClosePolicyViolation  uint16 = 1008
	CloseMessageTooBig    uint16 = 1009
	maxControlPayloadSize        = 125
)

var (
	// ErrMessageTooLarge is returned when a WebSocket binary message exceeds the configured limit.
	ErrMessageTooLarge = errors.New("remotews: message exceeds max size")
	// ErrUnsupportedFrame is returned when a peer sends a non-binary data frame.
	ErrUnsupportedFrame = errors.New("remotews: only binary frames are supported")
	// ErrProtocol is returned when a peer violates RFC 6455 framing rules.
	ErrProtocol = errors.New("remotews: websocket protocol error")
)

// Conn is a minimal RFC 6455 binary WebSocket connection.
type Conn struct {
	netConn  net.Conn
	br       *bufio.Reader
	isServer bool

	writeMu   sync.Mutex
	closeOnce sync.Once
}

// Upgrade performs an RFC 6455 WebSocket handshake on w and r.
func Upgrade(w http.ResponseWriter, r *http.Request) (*Conn, error) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return nil, errors.New("remotews: websocket upgrade requires GET")
	}
	if !headerContainsToken(r.Header, "Connection", "upgrade") ||
		!strings.EqualFold(strings.TrimSpace(r.Header.Get("Upgrade")), "websocket") {
		http.Error(w, "websocket upgrade required", http.StatusUpgradeRequired)
		return nil, errors.New("remotews: missing websocket upgrade headers")
	}
	if strings.TrimSpace(r.Header.Get("Sec-WebSocket-Version")) != "13" {
		w.Header().Set("Sec-WebSocket-Version", "13")
		http.Error(w, "unsupported websocket version", http.StatusUpgradeRequired)
		return nil, errors.New("remotews: unsupported websocket version")
	}
	key := strings.TrimSpace(r.Header.Get("Sec-WebSocket-Key"))
	if key == "" {
		http.Error(w, "missing Sec-WebSocket-Key", http.StatusBadRequest)
		return nil, errors.New("remotews: missing Sec-WebSocket-Key")
	}
	if rawKey, err := base64.StdEncoding.DecodeString(key); err != nil || len(rawKey) != 16 {
		http.Error(w, "invalid Sec-WebSocket-Key", http.StatusBadRequest)
		return nil, errors.New("remotews: invalid Sec-WebSocket-Key")
	}

	rc := http.NewResponseController(w)
	netConn, rw, err := rc.Hijack()
	if err != nil {
		return nil, fmt.Errorf("remotews: hijack failed: %w", err)
	}

	accept := computeAcceptKey(key)
	resp := "HTTP/1.1 101 Switching Protocols\r\n" +
		"Upgrade: websocket\r\n" +
		"Connection: Upgrade\r\n" +
		"Sec-WebSocket-Accept: " + accept + "\r\n\r\n"
	if _, err := rw.WriteString(resp); err != nil {
		_ = netConn.Close()
		return nil, err
	}
	if err := rw.Flush(); err != nil {
		_ = netConn.Close()
		return nil, err
	}

	return &Conn{
		netConn:  netConn,
		br:       rw.Reader,
		isServer: true,
	}, nil
}

// Dial connects to a WebSocket endpoint (ws:// or wss://) using RFC 6455.
// If the server rejects the upgrade with a non-101 HTTP status, the HTTP
// response is returned alongside a non-nil error so callers can inspect status.
func Dial(ctx context.Context, rawURL string, headers http.Header, tlsConfig *tls.Config) (*Conn, *http.Response, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, nil, err
	}
	host := u.Host
	useTLS := false
	switch strings.ToLower(u.Scheme) {
	case "ws", "http":
		if !strings.Contains(host, ":") {
			host += ":80"
		}
	case "wss", "https":
		useTLS = true
		if !strings.Contains(host, ":") {
			host += ":443"
		}
	default:
		return nil, nil, fmt.Errorf("remotews: unsupported scheme %q", u.Scheme)
	}

	dialer := &net.Dialer{Timeout: 10 * time.Second}
	var netConn net.Conn
	if useTLS {
		cfg := &tls.Config{MinVersion: tls.VersionTLS12}
		if tlsConfig != nil {
			cfg = tlsConfig.Clone()
		}
		if cfg.ServerName == "" {
			cfg.ServerName = u.Hostname()
		}
		// The WebSocket handshake below is plain HTTP/1.1 on the raw connection.
		// A config cloned from an HTTP client transport advertises h2, and the
		// server would then answer in HTTP/2 frames that this code cannot read.
		cfg.NextProtos = []string{"http/1.1"}
		netConn, err = (&tls.Dialer{NetDialer: dialer, Config: cfg}).DialContext(ctx, "tcp", host)
	} else {
		netConn, err = dialer.DialContext(ctx, "tcp", host)
	}
	if err != nil {
		return nil, nil, err
	}

	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		_ = netConn.Close()
		return nil, nil, err
	}
	wsKey := base64.StdEncoding.EncodeToString(nonce[:])

	path := u.RequestURI()
	if path == "" {
		path = "/"
	}
	var reqBuf strings.Builder
	reqBuf.WriteString("GET ")
	reqBuf.WriteString(path)
	reqBuf.WriteString(" HTTP/1.1\r\n")
	reqBuf.WriteString("Host: ")
	reqBuf.WriteString(u.Host)
	reqBuf.WriteString("\r\n")
	reqBuf.WriteString("Upgrade: websocket\r\n")
	reqBuf.WriteString("Connection: Upgrade\r\n")
	reqBuf.WriteString("Sec-WebSocket-Key: ")
	reqBuf.WriteString(wsKey)
	reqBuf.WriteString("\r\n")
	reqBuf.WriteString("Sec-WebSocket-Version: 13\r\n")
	for k, vals := range headers {
		for _, v := range vals {
			reqBuf.WriteString(k)
			reqBuf.WriteString(": ")
			reqBuf.WriteString(v)
			reqBuf.WriteString("\r\n")
		}
	}
	reqBuf.WriteString("\r\n")

	if dl, ok := ctx.Deadline(); ok {
		_ = netConn.SetDeadline(dl)
	}
	if _, err := io.WriteString(netConn, reqBuf.String()); err != nil {
		_ = netConn.Close()
		return nil, nil, err
	}

	br := bufio.NewReader(netConn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodGet})
	if err != nil {
		_ = netConn.Close()
		return nil, nil, err
	}
	_ = netConn.SetDeadline(time.Time{})

	if resp.StatusCode != http.StatusSwitchingProtocols {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 8192))
		_ = resp.Body.Close()
		_ = netConn.Close()
		resp.Body = io.NopCloser(strings.NewReader(string(body)))
		return nil, resp, fmt.Errorf("remotews: handshake failed with status %d", resp.StatusCode)
	}
	wantAccept := computeAcceptKey(wsKey)
	if strings.TrimSpace(resp.Header.Get("Sec-WebSocket-Accept")) != wantAccept {
		_ = netConn.Close()
		return nil, resp, errors.New("remotews: invalid Sec-WebSocket-Accept")
	}

	return &Conn{
		netConn:  netConn,
		br:       br,
		isServer: false,
	}, resp, nil
}

// ReadBinary reads 1 complete binary WebSocket message, handling Ping/Pong/Close
// control frames transparently. Never logs frame payload bytes.
func (c *Conn) ReadBinary(maxBytes int64, deadline time.Time) ([]byte, error) {
	if !deadline.IsZero() {
		if err := c.netConn.SetReadDeadline(deadline); err != nil {
			return nil, err
		}
	} else {
		_ = c.netConn.SetReadDeadline(time.Time{})
	}

	var assembled []byte
	inFragment := false

	for {
		fin, opcode, payload, err := c.readFrame(maxBytes - int64(len(assembled)))
		if err != nil {
			if errors.Is(err, ErrMessageTooLarge) {
				_ = c.Close(CloseMessageTooBig, "message too big")
			} else if errors.Is(err, ErrProtocol) {
				_ = c.Close(CloseProtocolError, "protocol error")
			}
			return nil, err
		}

		switch opcode {
		case opPing:
			if !fin || len(payload) > maxControlPayloadSize {
				_ = c.Close(CloseProtocolError, "invalid ping frame")
				return nil, ErrProtocol
			}
			_ = c.writeFrame(opPong, payload, time.Now().Add(5*time.Second))
			continue

		case opPong:
			if !fin || len(payload) > maxControlPayloadSize {
				_ = c.Close(CloseProtocolError, "invalid pong frame")
				return nil, ErrProtocol
			}
			continue

		case opClose:
			_ = c.Close(CloseNormal, "")
			return nil, io.EOF

		case opBinary:
			if inFragment {
				_ = c.Close(CloseProtocolError, "unexpected binary frame during fragmentation")
				return nil, ErrProtocol
			}
			if fin {
				return payload, nil
			}
			assembled = payload
			inFragment = true

		case opContinuation:
			if !inFragment {
				_ = c.Close(CloseProtocolError, "unexpected continuation frame")
				return nil, ErrProtocol
			}
			if int64(len(assembled))+int64(len(payload)) > maxBytes {
				_ = c.Close(CloseMessageTooBig, "message too big")
				return nil, ErrMessageTooLarge
			}
			assembled = append(assembled, payload...)
			if fin {
				return assembled, nil
			}

		case opText:
			_ = c.Close(CloseUnsupportedData, "binary frames only")
			return nil, ErrUnsupportedFrame

		default:
			_ = c.Close(CloseUnsupportedData, "unsupported opcode")
			return nil, ErrUnsupportedFrame
		}
	}
}

func (c *Conn) readFrame(maxPayload int64) (fin bool, opcode byte, payload []byte, err error) {
	var hdr [2]byte
	if _, err := io.ReadFull(c.br, hdr[:]); err != nil {
		return false, 0, nil, err
	}
	if hdr[0]&0x70 != 0 {
		return false, 0, nil, ErrProtocol
	}
	fin = (hdr[0] & 0x80) != 0
	opcode = hdr[0] & 0x0F
	masked := (hdr[1] & 0x80) != 0

	if c.isServer && !masked {
		return false, 0, nil, ErrProtocol
	}
	if !c.isServer && masked {
		return false, 0, nil, ErrProtocol
	}

	var length uint64
	lenCode := hdr[1] & 0x7F
	switch lenCode {
	case 126:
		var ext [2]byte
		if _, err := io.ReadFull(c.br, ext[:]); err != nil {
			return false, 0, nil, err
		}
		length = uint64(binary.BigEndian.Uint16(ext[:]))
	case 127:
		var ext [8]byte
		if _, err := io.ReadFull(c.br, ext[:]); err != nil {
			return false, 0, nil, err
		}
		length = binary.BigEndian.Uint64(ext[:])
		if length&(1<<63) != 0 {
			return false, 0, nil, ErrProtocol
		}
	default:
		length = uint64(lenCode)
	}

	isControl := opcode >= 0x8
	if isControl && length > maxControlPayloadSize {
		return false, 0, nil, ErrProtocol
	}
	if !isControl && (maxPayload < 0 || length > uint64(maxPayload)) {
		return false, 0, nil, ErrMessageTooLarge
	}

	var maskKey [4]byte
	if masked {
		if _, err := io.ReadFull(c.br, maskKey[:]); err != nil {
			return false, 0, nil, err
		}
	}

	payload = make([]byte, length)
	if length > 0 {
		if _, err := io.ReadFull(c.br, payload); err != nil {
			return false, 0, nil, err
		}
		if masked {
			for i := range payload {
				payload[i] ^= maskKey[i%4]
			}
		}
	}
	return fin, opcode, payload, nil
}

// WriteBinary writes 1 binary WebSocket frame.
func (c *Conn) WriteBinary(payload []byte, deadline time.Time) error {
	return c.writeFrame(opBinary, payload, deadline)
}

// WriteText writes 1 text WebSocket frame (used in negative tests to verify server rejects text frames).
func (c *Conn) WriteText(payload []byte, deadline time.Time) error {
	return c.writeFrame(opText, payload, deadline)
}

func (c *Conn) writeFrame(opcode byte, payload []byte, deadline time.Time) error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()

	if !deadline.IsZero() {
		if err := c.netConn.SetWriteDeadline(deadline); err != nil {
			return err
		}
	} else {
		_ = c.netConn.SetWriteDeadline(time.Time{})
	}

	maskBit := byte(0)
	if !c.isServer {
		maskBit = 0x80
	}

	var header [14]byte
	header[0] = 0x80 | (opcode & 0x0F)
	n := 2
	l := len(payload)
	switch {
	case l <= 125:
		header[1] = maskBit | byte(l)
	case l <= 65535:
		header[1] = maskBit | 126
		binary.BigEndian.PutUint16(header[2:4], uint16(l))
		n = 4
	default:
		header[1] = maskBit | 127
		binary.BigEndian.PutUint64(header[2:10], uint64(l))
		n = 10
	}

	var out []byte
	if !c.isServer {
		var maskKey [4]byte
		if _, err := rand.Read(maskKey[:]); err != nil {
			return err
		}
		copy(header[n:n+4], maskKey[:])
		n += 4
		out = make([]byte, n+l)
		copy(out, header[:n])
		for i := 0; i < l; i++ {
			out[n+i] = payload[i] ^ maskKey[i%4]
		}
	} else {
		out = make([]byte, n+l)
		copy(out, header[:n])
		copy(out[n:], payload)
	}

	_, err := c.netConn.Write(out)
	return err
}

// Close sends a WebSocket Close frame and closes the underlying network connection.
func (c *Conn) Close(code uint16, reason string) error {
	var closeErr error
	c.closeOnce.Do(func() {
		if len(reason) > maxControlPayloadSize-2 {
			reason = reason[:maxControlPayloadSize-2]
		}
		payload := make([]byte, 2+len(reason))
		binary.BigEndian.PutUint16(payload[:2], code)
		copy(payload[2:], reason)
		_ = c.writeFrame(opClose, payload, time.Now().Add(2*time.Second))
		closeErr = c.netConn.Close()
	})
	return closeErr
}

func computeAcceptKey(key string) string {
	h := sha1.New() // #nosec G401 -- RFC 6455 section 1.3 handshake key derivation
	_, _ = h.Write([]byte(key))
	_, _ = h.Write([]byte(wsGUID))
	return base64.StdEncoding.EncodeToString(h.Sum(nil))
}

func headerContainsToken(h http.Header, name, token string) bool {
	for _, v := range h.Values(name) {
		for _, part := range strings.Split(v, ",") {
			if strings.EqualFold(strings.TrimSpace(part), token) {
				return true
			}
		}
	}
	return false
}
