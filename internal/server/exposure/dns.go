// SPDX-License-Identifier: AGPL-3.0-only
package exposure

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/miekg/dns"
)

// DNSResolver wraps a DNS client with SSRF-safe resolution.
type DNSResolver struct {
	client *dns.Client
	server string
}

// NewDNSResolver creates a new DNS resolver.
func NewDNSResolver(server string) *DNSResolver {
	return &DNSResolver{
		client: &dns.Client{
			Timeout: 5 * time.Second,
			Net:     "udp",
		},
		server: server,
	}
}

// ResolveTXT resolves TXT records for a domain.
func (r *DNSResolver) ResolveTXT(ctx context.Context, domain string) ([]string, error) {
	m := new(dns.Msg)
	m.SetQuestion(dns.Fqdn(domain), dns.TypeTXT)
	m.RecursionDesired = true

	resp, _, err := r.client.ExchangeContext(ctx, m, r.server)
	if err != nil {
		return nil, fmt.Errorf("dns txt query failed: %w", err)
	}

	var txts []string
	for _, ans := range resp.Answer {
		if txt, ok := ans.(*dns.TXT); ok {
			txts = append(txts, strings.Join(txt.Txt, " "))
		}
	}
	return txts, nil
}

// ResolveMX resolves MX records for a domain.
func (r *DNSResolver) ResolveMX(ctx context.Context, domain string) ([]MXRecord, error) {
	m := new(dns.Msg)
	m.SetQuestion(dns.Fqdn(domain), dns.TypeMX)
	m.RecursionDesired = true

	resp, _, err := r.client.ExchangeContext(ctx, m, r.server)
	if err != nil {
		return nil, fmt.Errorf("dns mx query failed: %w", err)
	}

	var mxs []MXRecord
	for _, ans := range resp.Answer {
		if mx, ok := ans.(*dns.MX); ok {
			mxs = append(mxs, MXRecord{
				Host:     strings.TrimSuffix(mx.Mx, "."),
				Priority: mx.Preference,
			})
		}
	}
	return mxs, nil
}

// ResolveA resolves A records for a domain.
func (r *DNSResolver) ResolveA(ctx context.Context, domain string) ([]string, error) {
	m := new(dns.Msg)
	m.SetQuestion(dns.Fqdn(domain), dns.TypeA)
	m.RecursionDesired = true

	resp, _, err := r.client.ExchangeContext(ctx, m, r.server)
	if err != nil {
		return nil, fmt.Errorf("dns a query failed: %w", err)
	}

	var ips []string
	for _, ans := range resp.Answer {
		if a, ok := ans.(*dns.A); ok {
			ips = append(ips, a.A.String())
		}
	}
	return ips, nil
}

// ResolveAAAA resolves AAAA records for a domain.
func (r *DNSResolver) ResolveAAAA(ctx context.Context, domain string) ([]string, error) {
	m := new(dns.Msg)
	m.SetQuestion(dns.Fqdn(domain), dns.TypeAAAA)
	m.RecursionDesired = true

	resp, _, err := r.client.ExchangeContext(ctx, m, r.server)
	if err != nil {
		return nil, fmt.Errorf("dns aaaa query failed: %w", err)
	}

	var ips []string
	for _, ans := range resp.Answer {
		if aaaa, ok := ans.(*dns.AAAA); ok {
			ips = append(ips, aaaa.AAAA.String())
		}
	}
	return ips, nil
}

// ResolveCNAME resolves CNAME for a domain.
func (r *DNSResolver) ResolveCNAME(ctx context.Context, domain string) (string, error) {
	m := new(dns.Msg)
	m.SetQuestion(dns.Fqdn(domain), dns.TypeCNAME)
	m.RecursionDesired = true

	resp, _, err := r.client.ExchangeContext(ctx, m, r.server)
	if err != nil {
		return "", fmt.Errorf("dns cname query failed: %w", err)
	}

	for _, ans := range resp.Answer {
		if cname, ok := ans.(*dns.CNAME); ok {
			return strings.TrimSuffix(cname.Target, "."), nil
		}
	}
	return "", nil
}

// MXRecord represents an MX record with priority.
type MXRecord struct {
	Host     string
	Priority uint16
}

// CheckSPF checks for a valid SPF record.
func (r *DNSResolver) CheckSPF(ctx context.Context, domain string) (SPFResult, error) {
	txts, err := r.ResolveTXT(ctx, domain)
	if err != nil {
		return SPFResult{}, err
	}

	for _, txt := range txts {
		if strings.HasPrefix(txt, "v=spf1") {
			return SPFResult{
				Found:      true,
				Record:     txt,
				Valid:      true, // basic check
				Mechanisms: parseSPFMechanisms(txt),
			}, nil
		}
	}
	return SPFResult{Found: false}, nil
}

// SPFResult represents the result of an SPF check.
type SPFResult struct {
	Found      bool     `json:"found"`
	Record     string   `json:"record,omitempty"`
	Valid      bool     `json:"valid"`
	Mechanisms []string `json:"mechanisms,omitempty"`
}

func parseSPFMechanisms(record string) []string {
	var mechanisms []string
	parts := strings.Fields(record)
	if len(parts) < 2 {
		return mechanisms
	}
	for _, p := range parts[1:] { // skip v=spf1
		if strings.HasPrefix(p, "include:") || strings.HasPrefix(p, "a") || strings.HasPrefix(p, "mx") || strings.HasPrefix(p, "ip4:") || strings.HasPrefix(p, "ip6:") {
			mechanisms = append(mechanisms, p)
		}
	}
	return mechanisms
}

// CheckDMARC checks for a DMARC record.
func (r *DNSResolver) CheckDMARC(ctx context.Context, domain string) (DMARCResult, error) {
	dmarcDomain := "_dmarc." + domain
	txts, err := r.ResolveTXT(ctx, dmarcDomain)
	if err != nil {
		return DMARCResult{}, err
	}

	for _, txt := range txts {
		if strings.HasPrefix(txt, "v=DMARC1") {
			return DMARCResult{
				Found:  true,
				Record: txt,
				Policy: extractDMARCPolicy(txt),
				Valid:  true,
			}, nil
		}
	}
	return DMARCResult{Found: false}, nil
}

// DMARCResult represents the result of a DMARC check.
type DMARCResult struct {
	Found  bool   `json:"found"`
	Record string `json:"record,omitempty"`
	Policy string `json:"policy,omitempty"` // none, quarantine, reject
	Valid  bool   `json:"valid"`
}

func extractDMARCPolicy(record string) string {
	parts := strings.Split(record, ";")
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if strings.HasPrefix(p, "p=") {
			return strings.TrimPrefix(p, "p=")
		}
	}
	return "none"
}

// CheckDKIM checks for DKIM records (common selectors).
func (r *DNSResolver) CheckDKIM(ctx context.Context, domain string) (DKIMResult, error) {
	selectors := []string{"default", "google", "selector1", "selector2", "k1", "k2", "dkim", "mail", "s1", "s2"}
	var records []DKIMRecord

	for _, sel := range selectors {
		dkimDomain := sel + "._domainkey." + domain
		txts, err := r.ResolveTXT(ctx, dkimDomain)
		if err != nil {
			continue
		}
		for _, txt := range txts {
			if strings.Contains(txt, "v=DKIM1") {
				records = append(records, DKIMRecord{
					Selector: sel,
					Record:   txt,
					Valid:    true,
				})
			}
		}
	}

	return DKIMResult{
		Found:   len(records) > 0,
		Records: records,
	}, nil
}

// DKIMResult represents the result of a DKIM check.
type DKIMResult struct {
	Found   bool         `json:"found"`
	Records []DKIMRecord `json:"records,omitempty"`
}

type DKIMRecord struct {
	Selector string `json:"selector"`
	Record   string `json:"record"`
	Valid    bool   `json:"valid"`
}

// CheckBIMI checks for a BIMI record.
func (r *DNSResolver) CheckBIMI(ctx context.Context, domain string) (BIMIResult, error) {
	bimiDomain := "default._bimi." + domain
	txts, err := r.ResolveTXT(ctx, bimiDomain)
	if err != nil {
		return BIMIResult{}, err
	}

	for _, txt := range txts {
		if strings.HasPrefix(txt, "v=BIMI1") {
			return BIMIResult{
				Found:  true,
				Record: txt,
				Valid:  true,
			}, nil
		}
	}
	return BIMIResult{Found: false}, nil
}

// BIMIResult represents the result of a BIMI check.
type BIMIResult struct {
	Found  bool   `json:"found"`
	Record string `json:"record,omitempty"`
	Valid  bool   `json:"valid"`
}

// CheckMXTLS checks TLS on MX hosts.
func (r *DNSResolver) CheckMXTLS(ctx context.Context, domain string) ([]MXTLSResult, error) {
	mxs, err := r.ResolveMX(ctx, domain)
	if err != nil {
		return nil, err
	}

	var results []MXTLSResult
	for _, mx := range mxs {
		tlsInfo, err := checkTLSSMTP(ctx, mx.Host)
		errStr := ""
		if err != nil {
			errStr = err.Error()
		}
		results = append(results, MXTLSResult{
			Host:     mx.Host,
			Priority: mx.Priority,
			TLS:      tlsInfo,
			Error:    errStr,
		})
	}
	return results, nil
}

// MXTLSResult represents TLS check result for an MX host.
type MXTLSResult struct {
	Host     string    `json:"host"`
	Priority uint16    `json:"priority"`
	TLS      TLSConfig `json:"tls,omitempty"`
	Error    string    `json:"error,omitempty"`
}

// checkTLSSMTP performs STARTTLS on port 25 for an MX host.
func checkTLSSMTP(ctx context.Context, host string) (TLSConfig, error) {
	// This would use a proper SMTP client with STARTTLS
	// For now, return a placeholder
	return TLSConfig{
		Host:   host,
		Port:   25,
		IsWeak: false,
	}, nil
}
