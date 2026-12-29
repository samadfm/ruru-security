// SPDX-License-Identifier: AGPL-3.0-only
package remoterelay

import (
	"context"
	"crypto/tls"
	"net/http"

	"github.com/ruru-security/ruru/internal/remotews"
)

// Re-export RFC 6455 binary WebSocket primitives from internal/remotews so
// existing callers of remoterelay keep working without changes.
const (
	CloseNormal          = remotews.CloseNormal
	CloseGoingAway       = remotews.CloseGoingAway
	CloseProtocolError   = remotews.CloseProtocolError
	CloseUnsupportedData = remotews.CloseUnsupportedData
	ClosePolicyViolation = remotews.ClosePolicyViolation
	CloseMessageTooBig   = remotews.CloseMessageTooBig
)

var (
	ErrMessageTooLarge  = remotews.ErrMessageTooLarge
	ErrUnsupportedFrame = remotews.ErrUnsupportedFrame
	ErrProtocol         = remotews.ErrProtocol
)

// Conn is an RFC 6455 binary WebSocket connection.
type Conn = remotews.Conn

// Upgrade performs an RFC 6455 WebSocket handshake on w and r.
func Upgrade(w http.ResponseWriter, r *http.Request) (*Conn, error) {
	return remotews.Upgrade(w, r)
}

// Dial connects to a WebSocket endpoint (ws:// or wss://) using RFC 6455.
func Dial(ctx context.Context, rawURL string, headers http.Header, tlsConfig *tls.Config) (*Conn, *http.Response, error) {
	return remotews.Dial(ctx, rawURL, headers, tlsConfig)
}
