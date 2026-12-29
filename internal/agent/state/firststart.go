// SPDX-License-Identifier: AGPL-3.0-only

package state

import (
	"bytes"
	"context"
	"crypto"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"time"

	"github.com/ruru-security/ruru/internal/agent/enroll"
	"github.com/ruru-security/ruru/internal/signedcmd"
)

// BundleFileName is written by the installer next to the identity file.
const BundleFileName = "enrollment-bundle.json"

// ErrKeyMismatch means the stored certificate is not for the current key
// (for example the key was deleted). The agent must enroll again.
var ErrKeyMismatch = errors.New("state: certificate does not belong to this device key")

// Starter performs the first start: load the saved identity, or enroll with
// the installer bundle and save the result.
type Starter struct {
	Dir      string
	Key      crypto.Signer
	Hostname string
	Now      func() time.Time
	// HTTPClient builds the client for 1 Server (tests replace it).
	HTTPClient func(srv enroll.Server, conf *tls.Config) *http.Client
}

// Ensure returns a valid identity for Key, enrolling if needed. After a
// successful enrollment the bundle file (which holds the token) is deleted.
func (s *Starter) Ensure(ctx context.Context) (*Identity, error) {
	now := s.Now()
	id, err := Load(s.Dir, now)
	if err == nil {
		if err := matchesKey(id, s.Key); err != nil {
			return nil, err
		}
		return id, nil
	}
	if !errors.Is(err, ErrNotEnrolled) {
		return nil, err
	}
	raw, err := readBundle(s.Dir)
	if err != nil {
		return nil, err
	}
	b, err := enroll.ParseBundle(raw, now)
	if err != nil {
		return nil, err
	}
	sel := enroll.NewSelector(b.Servers, enroll.Server{})
	c := &enroll.Client{Bundle: b, Key: s.Key, Hostname: s.Hostname, Now: s.Now, HTTPClient: s.HTTPClient}
	if c.HTTPClient == nil {
		c.HTTPClient = DefaultHTTPClient
	}
	res, err := c.Enroll(ctx, sel)
	if err != nil {
		return nil, err
	}
	servers := make([]string, len(b.Servers))
	for i, srv := range b.Servers {
		servers[i] = "https://" + srv.String()
	}
	id = &Identity{Version: 1, DeviceID: res.DeviceID, TenantID: res.TenantID, Status: res.Status,
		CertDER: res.CertDER, CAPEM: res.CAPEM, CAPin: b.CAPin, Servers: servers,
		EnrollmentServers:  append([]string(nil), servers...),
		LastGood:           res.Server.String(),
		InstallationID:     b.InstallationID,
		RootAuthenticators: append([]signedcmd.RootAuthenticator(nil), b.RootAuthenticators...),
		AllowedOrigins:     append([]string(nil), b.AllowedOrigins...),
		RenewAt:            res.RenewAt, EnrolledAt: now}
	if err := Save(s.Dir, id, now); err != nil {
		return nil, err
	}
	// The token is no longer needed; remove it so it can not be reused.
	if root, err := os.OpenRoot(s.Dir); err == nil {
		_ = root.Remove(BundleFileName)
		_ = root.Close()
	}
	return id, nil
}

func readBundle(dir string) ([]byte, error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	f, err := root.Open(BundleFileName)
	if err != nil {
		return nil, fmt.Errorf("state: no identity and no enrollment bundle: %w", err)
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, enroll.MaxBundleBytes+1))
	if err != nil {
		return nil, err
	}
	return bytes.TrimPrefix(raw, []byte("\xef\xbb\xbf")), nil // PowerShell may add a UTF-8 BOM
}

func matchesKey(id *Identity, key crypto.Signer) error {
	cert, err := x509.ParseCertificate(id.CertDER)
	if err != nil {
		return err
	}
	pub, err := x509.MarshalPKIXPublicKey(key.Public())
	if err != nil || !bytes.Equal(pub, cert.RawSubjectPublicKeyInfo) {
		return ErrKeyMismatch
	}
	return nil
}

// DefaultHTTPClient is a small, time bounded client for agent requests.
func DefaultHTTPClient(_ enroll.Server, conf *tls.Config) *http.Client {
	return &http.Client{
		Timeout: 30 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: conf, ForceAttemptHTTP2: true, MaxIdleConns: 2,
			IdleConnTimeout: 90 * time.Second, TLSHandshakeTimeout: 10 * time.Second,
			ResponseHeaderTimeout: 20 * time.Second, Proxy: nil,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// SessionTLSConfig is used after enrollment: mutual TLS with the device
// certificate, trusting only the stored, pinned installation CA.
func SessionTLSConfig(id *Identity, key crypto.Signer, serverName string, now func() time.Time) (*tls.Config, error) {
	conf := enroll.PinnedTLSConfig(id.CAPin, serverName, now)
	conf.Certificates = []tls.Certificate{{Certificate: [][]byte{id.CertDER}, PrivateKey: key}}
	return conf, nil
}
