// SPDX-License-Identifier: AGPL-3.0-only
package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"

	serverenroll "github.com/ruru-security/ruru/internal/server/enroll"
	"github.com/ruru-security/ruru/internal/server/masterkey"
)

var (
	caKeyAAD        = []byte("ruru-installation-ca-v1")
	consoleCAKeyAAD = []byte("ruru-console-ca-v1")
)

// loadOrCreatePersistedCA reloads the agent installation CA from dataDir using
// mk to unseal its private key, or creates and seals a new ECDSA P-256 CA on
// first start so enrolled agents keep trusting the installation across restarts.
func loadOrCreatePersistedCA(dataDir string, mk *masterkey.Key) (*serverenroll.CA, error) {
	if dataDir == "" || mk == nil {
		return serverenroll.NewCA("Ruru Installation CA", time.Now())
	}
	return loadOrCreateSealedCA(dataDir, mk, "ruru-ca.crt", "ruru-ca.key.sealed", caKeyAAD, func(now time.Time) (*x509.Certificate, *ecdsa.PrivateKey, error) {
		return generateUnconstrainedAgentCA(now)
	})
}

// loadOrCreatePersistedConsoleCA reloads the separate, name-constrained Console
// CA from dataDir using mk to unseal its private key, or creates and
// seals a new one restricted strictly to local console hostnames and narrow IP ranges.
// If an existing persisted Console CA does not cover newly required SAN names or
// LAN IP ranges (for example when switching to LAN mode with a new FQDN, B-012),
// it is cleanly regenerated and re-sealed with the expanded local constraints.
func loadOrCreatePersistedConsoleCA(dataDir string, mk *masterkey.Key, extraNames []string) (*serverenroll.CA, error) {
	names, _ := collectLocalSANs(extraNames, nil)
	cleanNames := sanitizeConsoleCANames(names)
	nets := buildConsoleCANets()
	if dataDir == "" || mk == nil {
		return serverenroll.NewConsoleCA("Ruru Server", cleanNames, nets, time.Now().UTC())
	}
	ca, err := loadOrCreateSealedCA(dataDir, mk, "ruru-console-ca.crt", "ruru-console-ca.key.sealed", consoleCAKeyAAD, func(now time.Time) (*x509.Certificate, *ecdsa.PrivateKey, error) {
		return generateConstrainedConsoleCA("Ruru Server", cleanNames, nets, now)
	})
	if err != nil {
		return nil, err
	}
	if consoleCACoversRanges(ca.Cert, cleanNames, nets) {
		if err := ensureConsoleCADERFile(dataDir, ca.Cert); err != nil {
			return nil, err
		}
		return ca, nil
	}
	// Regenerate persisted Console CA so new LAN hostnames / A2 RFC1918+loopback ranges pass name constraints.
	ca, err = regenerateSealedCA(dataDir, mk, "ruru-console-ca.crt", "ruru-console-ca.key.sealed", consoleCAKeyAAD, func(now time.Time) (*x509.Certificate, *ecdsa.PrivateKey, error) {
		return generateConstrainedConsoleCA("Ruru Server", cleanNames, nets, now)
	})
	if err != nil {
		return nil, err
	}
	if err := ensureConsoleCADERFile(dataDir, ca.Cert); err != nil {
		return nil, err
	}
	return ca, nil
}

// ensureConsoleCADERFile writes ruru-console-ca.der alongside ruru-console-ca.crt
// with the same directory ACL whenever missing or out of sync.
func ensureConsoleCADERFile(dataDir string, cert *x509.Certificate) error {
	if dataDir == "" || cert == nil || len(cert.Raw) == 0 {
		return nil
	}
	root, err := os.OpenRoot(filepath.Clean(dataDir))
	if err != nil {
		return fmt.Errorf("open data dir for console CA DER: %w", err)
	}
	defer func() { _ = root.Close() }()
	if existing, err := readSmallFile(root, "ruru-console-ca.der", 32<<10); err == nil && bytes.Equal(existing, cert.Raw) {
		return nil
	}
	if err := writeSmallFile(root, "ruru-console-ca.der", cert.Raw); err != nil {
		return fmt.Errorf("write ruru-console-ca.der: %w", err)
	}
	return nil
}

func consoleCACoversRanges(caCert *x509.Certificate, names []string, requiredNets []*net.IPNet) bool {
	if caCert == nil || !caCert.PermittedDNSDomainsCritical {
		return false
	}
	for _, wantName := range names {
		matched := false
		for _, allowed := range caCert.PermittedDNSDomains {
			if strings.EqualFold(wantName, allowed) || strings.HasSuffix(strings.ToLower(wantName), "."+strings.ToLower(allowed)) {
				matched = true
				break
			}
		}
		if !matched {
			return false
		}
	}
	haveNets := make(map[string]struct{}, len(caCert.PermittedIPRanges))
	for _, allowedNet := range caCert.PermittedIPRanges {
		if allowedNet != nil {
			haveNets[(&net.IPNet{IP: allowedNet.IP.Mask(allowedNet.Mask), Mask: allowedNet.Mask}).String()] = struct{}{}
		}
	}
	for _, wantNet := range requiredNets {
		if wantNet == nil {
			continue
		}
		key := (&net.IPNet{IP: wantNet.IP.Mask(wantNet.Mask), Mask: wantNet.Mask}).String()
		if _, ok := haveNets[key]; !ok {
			return false
		}
	}
	return true
}

func regenerateSealedCA(
	dataDir string,
	mk *masterkey.Key,
	certName, keyName string,
	aad []byte,
	createFn func(now time.Time) (*x509.Certificate, *ecdsa.PrivateKey, error),
) (*serverenroll.CA, error) {
	cleanedDir := filepath.Clean(dataDir)
	if err := os.MkdirAll(cleanedDir, 0o700); err != nil {
		return nil, fmt.Errorf("create CA data dir: %w", err)
	}
	root, err := os.OpenRoot(cleanedDir)
	if err != nil {
		return nil, fmt.Errorf("open CA data dir: %w", err)
	}
	defer func() { _ = root.Close() }()

	cert, key, err := createFn(time.Now().UTC())
	if err != nil {
		return nil, err
	}
	pkcs8, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, err
	}
	defer clearKeyBuf(pkcs8)

	sealed, err := mk.Seal(aad, pkcs8)
	if err != nil {
		return nil, fmt.Errorf("seal %s: %w", keyName, err)
	}
	if err := writeSmallFile(root, keyName, sealed); err != nil {
		return nil, fmt.Errorf("write %s: %w", keyName, err)
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})
	if err := writeSmallFile(root, certName, pemBytes); err != nil {
		return nil, fmt.Errorf("write %s: %w", certName, err)
	}
	return serverenroll.LoadCA(cert, key)
}

func loadOrCreateSealedCA(
	dataDir string,
	mk *masterkey.Key,
	certName, keyName string,
	aad []byte,
	createFn func(now time.Time) (*x509.Certificate, *ecdsa.PrivateKey, error),
) (*serverenroll.CA, error) {
	cleanedDir := filepath.Clean(dataDir)
	if err := os.MkdirAll(cleanedDir, 0o700); err != nil {
		return nil, fmt.Errorf("create CA data dir: %w", err)
	}
	root, err := os.OpenRoot(cleanedDir)
	if err != nil {
		return nil, fmt.Errorf("open CA data dir: %w", err)
	}
	defer func() { _ = root.Close() }()

	certPEM, certErr := readSmallFile(root, certName, 32<<10)
	sealedKey, keyErr := readSmallFile(root, keyName, 32<<10)
	if certErr == nil && keyErr == nil {
		block, _ := pem.Decode(certPEM)
		if block == nil || block.Type != "CERTIFICATE" {
			return nil, fmt.Errorf("corrupt %s", certName)
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("parse %s: %w", certName, err)
		}
		keyDER, err := mk.Open(aad, sealedKey)
		if err != nil {
			return nil, fmt.Errorf("unseal %s: %w", keyName, err)
		}
		defer clearKeyBuf(keyDER)
		privAny, err := x509.ParsePKCS8PrivateKey(keyDER)
		if err != nil {
			return nil, fmt.Errorf("parse unsealed CA key %s: %w", keyName, err)
		}
		signer, ok := privAny.(*ecdsa.PrivateKey)
		if !ok {
			return nil, fmt.Errorf("persisted CA key %s is not ECDSA", keyName)
		}
		return serverenroll.LoadCA(cert, signer)
	}
	if !errors.Is(certErr, os.ErrNotExist) || !errors.Is(keyErr, os.ErrNotExist) {
		return nil, fmt.Errorf("incomplete persisted CA state for %s (cert=%v key=%v)", certName, certErr, keyErr)
	}

	cert, key, err := createFn(time.Now().UTC())
	if err != nil {
		return nil, err
	}
	pkcs8, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, err
	}
	defer clearKeyBuf(pkcs8)

	sealed, err := mk.Seal(aad, pkcs8)
	if err != nil {
		return nil, fmt.Errorf("seal %s: %w", keyName, err)
	}
	if err := writeSmallFile(root, keyName, sealed); err != nil {
		return nil, fmt.Errorf("write %s: %w", keyName, err)
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})
	if err := writeSmallFile(root, certName, pemBytes); err != nil {
		return nil, fmt.Errorf("write %s: %w", certName, err)
	}
	return serverenroll.LoadCA(cert, key)
}

func generateUnconstrainedAgentCA(now time.Time) (*x509.Certificate, *ecdsa.PrivateKey, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	serial, err := randomCASerial()
	if err != nil {
		return nil, nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "Ruru Installation CA", Organization: []string{"Ruru Server"}},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(serverenroll.CAValidity),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            0,
		MaxPathLenZero:        true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, nil, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, nil, err
	}
	return cert, key, nil
}

func generateConstrainedConsoleCA(installation string, names []string, nets []*net.IPNet, now time.Time) (*x509.Certificate, *ecdsa.PrivateKey, error) {
	if len(names) == 0 && len(nets) == 0 {
		return nil, nil, errors.New("console CA requires at least 1 permitted name or network")
	}
	for _, n := range names {
		if n == "" || strings.HasPrefix(n, ".") || strings.Contains(n, "*") {
			return nil, nil, errors.New("console CA names must be exact hostnames")
		}
	}
	for _, n := range nets {
		if !isAllowedConsoleCARange(n) {
			return nil, nil, errors.New("console CA network too wide")
		}
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	serial, err := randomCASerial()
	if err != nil {
		return nil, nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber:                serial,
		Subject:                     pkix.Name{CommonName: "Ruru Console CA (restricted)", Organization: []string{installation}},
		NotBefore:                   now.Add(-5 * time.Minute),
		NotAfter:                    now.Add(serverenroll.ConsoleCAValidity),
		KeyUsage:                    x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		ExtKeyUsage:                 []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid:       true,
		IsCA:                        true,
		MaxPathLen:                  0,
		MaxPathLenZero:              true,
		PermittedDNSDomainsCritical: true,
		PermittedDNSDomains:         names,
		PermittedIPRanges:           nets,
		ExcludedEmailAddresses:      []string{""},
		ExcludedURIDomains:          []string{""},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, nil, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, nil, err
	}
	return cert, key, nil
}

func sanitizeConsoleCANames(names []string) []string {
	out := make([]string, 0, len(names))
	for _, n := range names {
		n = strings.TrimSpace(n)
		if n == "" || strings.HasPrefix(n, ".") || strings.Contains(n, "*") {
			continue
		}
		out = append(out, n)
	}
	return out
}

func isAllowedConsoleCARange(n *net.IPNet) bool {
	if n == nil {
		return false
	}
	ones, bits := n.Mask.Size()
	if bits == 0 {
		return false
	}
	canonical := (&net.IPNet{IP: n.IP.Mask(n.Mask), Mask: n.Mask}).String()
	switch canonical {
	case "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "::1/128":
		return true
	}
	if bits == 32 {
		return ones >= 16
	}
	if bits == 128 {
		return ones >= 48
	}
	return false
}

// buildConsoleCANets returns ONLY the stable RFC 1918 private + loopback IP
// ranges for Console CA X.509 Name Constraints (A2). Current host/DHCP IPs are
// placed exclusively in the leaf server certificate, never in the Console CA.
func buildConsoleCANets() []*net.IPNet {
	cidrs := []string{
		"10.0.0.0/8",
		"172.16.0.0/12",
		"192.168.0.0/16",
		"127.0.0.0/8",
		"::1/128",
	}
	nets := make([]*net.IPNet, 0, len(cidrs))
	for _, cidr := range cidrs {
		_, n, err := net.ParseCIDR(cidr)
		if err == nil && n != nil {
			nets = append(nets, n)
		}
	}
	return nets
}

func randomCASerial() (*big.Int, error) {
	limit := new(big.Int).Lsh(big.NewInt(1), 128)
	return rand.Int(rand.Reader, limit)
}

func readSmallFile(root *os.Root, name string, maxBytes int64) ([]byte, error) {
	f, err := root.Open(name)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	return io.ReadAll(io.LimitReader(f, maxBytes))
}

func writeSmallFile(root *os.Root, name string, data []byte) error {
	f, err := root.OpenFile(name, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}

func clearKeyBuf(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
