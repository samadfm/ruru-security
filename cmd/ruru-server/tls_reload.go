// SPDX-License-Identifier: AGPL-3.0-only
package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"net"
	"sort"
	"strings"
	"sync"
	"time"

	serverenroll "github.com/ruru-security/ruru/internal/server/enroll"
)

// AgentCertManager holds the live port 8443 agent gateway leaf certificate and
// supports zero-downtime hot reload through tls.Config.GetCertificate when
// public names are saved or local interface IPs change (B-052 R2.4).
type AgentCertManager struct {
	mu         sync.RWMutex
	ca         *serverenroll.CA
	current    *tls.Certificate
	extraNames []string
	lastIPKeys []string
	nowFn      func() time.Time
}

// NewAgentCertManager creates an AgentCertManager and issues the initial leaf cert.
func NewAgentCertManager(ca *serverenroll.CA, extraNames []string, initialIPs []net.IP, nowFn func() time.Time) (*AgentCertManager, error) {
	if nowFn == nil {
		nowFn = time.Now
	}
	m := &AgentCertManager{
		ca:    ca,
		nowFn: nowFn,
	}
	if err := m.Reissue(extraNames, initialIPs); err != nil {
		return nil, err
	}
	return m, nil
}

// GetCertificate implements tls.Config.GetCertificate for live hot reload.
func (m *AgentCertManager) GetCertificate(_ *tls.ClientHelloInfo) (*tls.Certificate, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.current, nil
}

// Reissue mints a fresh leaf certificate signed by the existing installation CA
// covering localhost, 127.0.0.1, ::1, extraNames, and ips, and swaps it atomically.
func (m *AgentCertManager) Reissue(extraNames []string, ips []net.IP) error {
	now := m.nowFn().UTC()
	nameSet := map[string]struct{}{"localhost": {}}
	ipMap := map[string]net.IP{
		"127.0.0.1": net.ParseIP("127.0.0.1"),
		"::1":       net.ParseIP("::1"),
	}

	var cleanNames []string
	for _, raw := range extraNames {
		s := strings.ToLower(strings.TrimSpace(raw))
		if s == "" {
			continue
		}
		if ip := net.ParseIP(s); ip != nil {
			ipMap[ip.String()] = ip
			continue
		}
		nameSet[s] = struct{}{}
	}
	for _, ip := range ips {
		if ip != nil {
			ipMap[ip.String()] = ip
		}
	}

	for n := range nameSet {
		cleanNames = append(cleanNames, n)
	}
	sort.Strings(cleanNames)

	var ipKeys []string
	for k := range ipMap {
		ipKeys = append(ipKeys, k)
	}
	sort.Strings(ipKeys)
	cleanIPs := make([]net.IP, 0, len(ipKeys))
	for _, k := range ipKeys {
		cleanIPs = append(cleanIPs, ipMap[k])
	}

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	leafCert, err := m.ca.IssueServer(&leafKey.PublicKey, cleanNames, cleanIPs, now)
	if err != nil {
		return err
	}
	pair := &tls.Certificate{
		Certificate: [][]byte{leafCert.Raw, m.ca.Cert.Raw},
		PrivateKey:  leafKey,
		Leaf:        leafCert,
	}

	m.mu.Lock()
	m.current = pair
	m.extraNames = append([]string(nil), extraNames...)
	m.lastIPKeys = ipKeys
	m.mu.Unlock()
	return nil
}

// CheckInterfaceChange compares currentIPs against the last issued IP set and
// automatically reissues the leaf certificate if any interface IP changed (R2.4).
func (m *AgentCertManager) CheckInterfaceChange(currentIPs []net.IP) (bool, error) {
	ipSet := map[string]struct{}{"127.0.0.1": {}, "::1": {}}
	for _, ip := range currentIPs {
		if ip != nil {
			ipSet[ip.String()] = struct{}{}
		}
	}
	nextKeys := make([]string, 0, len(ipSet))
	for k := range ipSet {
		nextKeys = append(nextKeys, k)
	}
	sort.Strings(nextKeys)

	m.mu.RLock()
	same := len(nextKeys) == len(m.lastIPKeys)
	if same {
		for i := range nextKeys {
			if nextKeys[i] != m.lastIPKeys[i] {
				same = false
				break
			}
		}
	}
	namesCopy := append([]string(nil), m.extraNames...)
	m.mu.RUnlock()

	if same {
		return false, nil
	}
	if err := m.Reissue(namesCopy, currentIPs); err != nil {
		return false, err
	}
	return true, nil
}
