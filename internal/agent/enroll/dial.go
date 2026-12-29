// SPDX-License-Identifier: AGPL-3.0-only
package enroll

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"strconv"
	"time"
)

// DefaultStaggerDelay is the B-052 R2.1 Happy-Eyeballs stagger interval
// between concurrent server dial attempts (avoids 30s sequential timeouts
// under hairpin NAT).
const DefaultStaggerDelay = 300 * time.Millisecond

// StaggeredDial dials servers concurrently with a stagger delay (default 300ms)
// and returns the first server that completes the TLS 1.3 handshake verified
// against baseTLS (pinned CA + installation URI SAN). All other in-flight
// attempts are cancelled immediately.
func StaggeredDial(ctx context.Context, servers []Server, baseTLS *tls.Config, stagger time.Duration) (Server, *tls.Conn, error) {
	if len(servers) == 0 {
		return Server{}, nil, errors.New("enroll: no server addresses to dial")
	}
	if baseTLS == nil {
		return Server{}, nil, errors.New("enroll: TLS config is required")
	}
	if stagger <= 0 {
		stagger = DefaultStaggerDelay
	}

	dialCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	type dialResult struct {
		srv  Server
		conn *tls.Conn
		err  error
	}
	results := make(chan dialResult, len(servers))

	for i, srv := range servers {
		idx := i
		target := srv
		go func() {
			if idx > 0 {
				timer := time.NewTimer(time.Duration(idx) * stagger)
				select {
				case <-dialCtx.Done():
					timer.Stop()
					results <- dialResult{srv: target, err: dialCtx.Err()}
					return
				case <-timer.C:
				}
			}

			tlsConf := baseTLS.Clone()
			if tlsConf.ServerName == "" && net.ParseIP(target.Host) == nil {
				tlsConf.ServerName = target.Host
			}
			addr := net.JoinHostPort(target.Host, strconv.Itoa(int(target.Port)))
			d := &tls.Dialer{
				NetDialer: &net.Dialer{Timeout: 10 * time.Second},
				Config:    tlsConf,
			}
			rawConn, err := d.DialContext(dialCtx, "tcp", addr)
			if err != nil {
				results <- dialResult{srv: target, err: err}
				return
			}
			tlsConn, ok := rawConn.(*tls.Conn)
			if !ok {
				_ = rawConn.Close()
				results <- dialResult{srv: target, err: errors.New("enroll: unexpected non-TLS connection")}
				return
			}
			select {
			case results <- dialResult{srv: target, conn: tlsConn}:
			case <-dialCtx.Done():
				_ = tlsConn.Close()
			}
		}()
	}

	var firstErr error
	for received := 0; received < len(servers); received++ {
		select {
		case <-ctx.Done():
			return Server{}, nil, ctx.Err()
		case res := <-results:
			if res.err == nil && res.conn != nil {
				cancel()
				return res.srv, res.conn, nil
			}
			if firstErr == nil && res.err != nil {
				firstErr = res.err
			}
		}
	}
	if firstErr == nil {
		firstErr = errors.New("enroll: all server dial attempts failed")
	}
	return Server{}, nil, fmt.Errorf("enroll: staggered dial failed: %w", firstErr)
}
