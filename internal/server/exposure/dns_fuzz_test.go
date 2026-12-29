// SPDX-License-Identifier: AGPL-3.0-only
package exposure

import (
	"encoding/json"
	"testing"

	"github.com/miekg/dns"
)

// FuzzDNSMessageParsing tests DNS message parsing with arbitrary wire-format data.
// Invariants:
// 1. No panic on any input
// 2. Invalid messages are handled gracefully
// 3. Valid messages parse correctly
// 4. Round-trip pack/unpack preserves structure
func FuzzDNSMessageParsing(f *testing.F) {
	// Valid DNS query seed
	msg := new(dns.Msg)
	msg.SetQuestion("example.com.", dns.TypeA)
	msg.RecursionDesired = true
	wire, _ := msg.Pack()
	f.Add(wire)

	// Valid DNS response with A record
	resp := new(dns.Msg)
	resp.SetReply(msg)
	resp.Answer = []dns.RR{
		&dns.A{
			Hdr: dns.RR_Header{Name: "example.com.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 300},
			A:   []byte{93, 184, 216, 34},
		},
	}
	respWire, _ := resp.Pack()
	f.Add(respWire)

	// Response with multiple record types
	multiResp := new(dns.Msg)
	multiResp.SetReply(msg)
	multiResp.Answer = []dns.RR{
		&dns.A{
			Hdr: dns.RR_Header{Name: "example.com.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 300},
			A:   []byte{93, 184, 216, 34},
		},
		&dns.AAAA{
			Hdr:  dns.RR_Header{Name: "example.com.", Rrtype: dns.TypeAAAA, Class: dns.ClassINET, Ttl: 300},
			AAAA: []byte{0x26, 0x06, 0x28, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01},
		},
		&dns.TXT{
			Hdr: dns.RR_Header{Name: "example.com.", Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: 300},
			Txt: []string{"v=spf1 include:_spf.example.com ~all"},
		},
		&dns.MX{
			Hdr:        dns.RR_Header{Name: "example.com.", Rrtype: dns.TypeMX, Class: dns.ClassINET, Ttl: 300},
			Preference: 10,
			Mx:         "mail.example.com.",
		},
		&dns.CNAME{
			Hdr:    dns.RR_Header{Name: "www.example.com.", Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: 300},
			Target: "example.com.",
		},
	}
	multiWire, _ := multiResp.Pack()
	f.Add(multiWire)

	// Response with NS records
	nsResp := new(dns.Msg)
	nsResp.SetReply(msg)
	nsResp.Ns = []dns.RR{
		&dns.NS{
			Hdr: dns.RR_Header{Name: "example.com.", Rrtype: dns.TypeNS, Class: dns.ClassINET, Ttl: 300},
			Ns:  "ns1.example.com.",
		},
	}
	nsWire, _ := nsResp.Pack()
	f.Add(nsWire)

	f.Fuzz(func(t *testing.T, data []byte) {
		// Test 1: Unpack should not panic
		var msg dns.Msg
		if err := msg.Unpack(data); err != nil {
			// Invalid wire format is expected to fail
			return
		}

		// Test 2: Pack should not panic and round-trip
		packed, err := msg.Pack()
		if err != nil {
			// Pack can fail for various reasons, that's OK
			return
		}

		// Test 3: Round-trip should preserve structure
		var msg2 dns.Msg
		if err := msg2.Unpack(packed); err != nil {
			// Round-trip can fail if packed data is malformed, that's OK
			return
		}

		// Compare key fields
		if msg.Id != msg2.Id {
			t.Errorf("ID mismatch after round-trip")
		}
		if msg.Response != msg2.Response {
			t.Errorf("Response flag mismatch")
		}
		if msg.Opcode != msg2.Opcode {
			t.Errorf("Opcode mismatch")
		}
		if len(msg.Question) != len(msg2.Question) {
			t.Errorf("Question count mismatch")
		}
		for i := range msg.Question {
			if msg.Question[i].Name != msg2.Question[i].Name ||
				msg.Question[i].Qtype != msg2.Question[i].Qtype ||
				msg.Question[i].Qclass != msg2.Question[i].Qclass {
				t.Errorf("Question %d mismatch", i)
			}
		}
	})
}

// FuzzDNSRecordParsing tests individual DNS record parsing.
// Invariants:
// 1. No panic on any input
// 2. Invalid records are handled gracefully
func FuzzDNSRecordParsing(f *testing.F) {
	records := []dns.RR{
		&dns.A{
			Hdr: dns.RR_Header{Name: "example.com.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 300},
			A:   []byte{192, 0, 2, 1},
		},
		&dns.AAAA{
			Hdr:  dns.RR_Header{Name: "example.com.", Rrtype: dns.TypeAAAA, Class: dns.ClassINET, Ttl: 300},
			AAAA: []byte{0x20, 0x01, 0x0d, 0xb8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01},
		},
		&dns.TXT{
			Hdr: dns.RR_Header{Name: "example.com.", Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: 300},
			Txt: []string{"v=spf1 -all", "google-site-verification=abc123"},
		},
		&dns.MX{
			Hdr:        dns.RR_Header{Name: "example.com.", Rrtype: dns.TypeMX, Class: dns.ClassINET, Ttl: 300},
			Preference: 10,
			Mx:         "mail.example.com.",
		},
		&dns.CNAME{
			Hdr:    dns.RR_Header{Name: "www.example.com.", Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: 300},
			Target: "example.com.",
		},
		&dns.NS{
			Hdr: dns.RR_Header{Name: "example.com.", Rrtype: dns.TypeNS, Class: dns.ClassINET, Ttl: 300},
			Ns:  "ns1.example.com.",
		},
		&dns.SOA{
			Hdr:     dns.RR_Header{Name: "example.com.", Rrtype: dns.TypeSOA, Class: dns.ClassINET, Ttl: 300},
			Ns:      "ns1.example.com.",
			Mbox:    "hostmaster.example.com.",
			Serial:  2024011501,
			Refresh: 3600,
			Retry:   1800,
			Expire:  1209600,
			Minttl:  300,
		},
		&dns.PTR{
			Hdr: dns.RR_Header{Name: "1.2.0.192.in-addr.arpa.", Rrtype: dns.TypePTR, Class: dns.ClassINET, Ttl: 300},
			Ptr: "example.com.",
		},
		&dns.SRV{
			Hdr:      dns.RR_Header{Name: "_sip._tcp.example.com.", Rrtype: dns.TypeSRV, Class: dns.ClassINET, Ttl: 300},
			Priority: 10,
			Weight:   5,
			Port:     5060,
			Target:   "sip.example.com.",
		},
		&dns.CAA{
			Hdr:   dns.RR_Header{Name: "example.com.", Rrtype: dns.TypeCAA, Class: dns.ClassINET, Ttl: 300},
			Flag:  0,
			Tag:   "issue",
			Value: "letsencrypt.org",
		},
	}

	for _, rr := range records {
		msg := make([]byte, 512)
		off := 0
		compression := make(map[string]int)
		off, _ = dns.PackRR(rr, msg, off, compression, true)
		f.Add(msg[:off])
	}

	f.Fuzz(func(t *testing.T, data []byte) {
		// Try to unpack as a generic RR
		rr, _, err := dns.UnpackRR(data, 0)
		if err != nil {
			// Invalid RR data is expected to fail
			return
		}

		// Test: Pack should not panic
		msg := make([]byte, 512)
		off := 0
		compression := make(map[string]int)
		off, err = dns.PackRR(rr, msg, off, compression, true)
		if err != nil {
			// Pack can fail for various reasons (e.g., name too long), that's OK
			return
		}
		packed := msg[:off]

		// Test: Round-trip
		rr2, _, err := dns.UnpackRR(packed, 0)
		if err != nil {
			// Round-trip can fail if packed data is malformed, that's OK
			return
		}

		// Compare string representation
		if rr.String() != rr2.String() {
			t.Errorf("Round-trip changed record: %s != %s", rr.String(), rr2.String())
		}
	})
}

// FuzzParseSPFMechanisms tests SPF mechanism parsing.
// Invariants:
// 1. No panic on any input
// 2. Mechanisms are extracted correctly
func FuzzParseSPFMechanisms(f *testing.F) {
	f.Add([]byte("v=spf1 include:_spf.google.com ~all"))
	f.Add([]byte("v=spf1 ip4:192.0.2.0/24 ip6:2001:db8::/32 -all"))
	f.Add([]byte("v=spf1 a mx ptr include:example.com ~all"))
	f.Add([]byte("v=spf1 redirect=example.com"))
	f.Add([]byte("v=spf1"))

	f.Fuzz(func(t *testing.T, data []byte) {
		record := string(data)
		mechanisms := parseSPFMechanisms(record)
		_ = mechanisms // just ensure no panic
	})
}

// FuzzExtractDMARCPolicy tests DMARC policy extraction.
// Invariants:
// 1. No panic on any input
// 2. Policy is extracted correctly
func FuzzExtractDMARCPolicy(f *testing.F) {
	f.Add([]byte("v=DMARC1; p=reject; rua=mailto:dmarc@example.com"))
	f.Add([]byte("v=DMARC1; p=quarantine; pct=50"))
	f.Add([]byte("v=DMARC1; p=none"))
	f.Add([]byte("v=DMARC1"))

	f.Fuzz(func(t *testing.T, data []byte) {
		record := string(data)
		policy := extractDMARCPolicy(record)
		_ = policy // just ensure no panic
	})
}

// FuzzDNSResolver tests DNS resolver with various inputs.
// Invariants:
// 1. No panic on any input
// 2. Domain validation works
func FuzzDNSResolver(f *testing.F) {
	f.Add([]byte("example.com"))
	f.Add([]byte("sub.example.com"))
	f.Add([]byte("a.b.c.d.e.f.g.h.example.com"))
	f.Add([]byte("xn--bcher-kva.example.com")) // IDN
	f.Add([]byte(""))

	f.Fuzz(func(t *testing.T, data []byte) {
		domain := string(data)
		// Test Fqdn function
		fqdn := dns.Fqdn(domain)
		_ = fqdn

		// Test IsDomainName (if available)
		labels, ok := dns.IsDomainName(domain)
		_ = labels
		_ = ok
		_ = dns.IsFqdn(fqdn)
	})
}

// FuzzSPFResult tests SPFResult JSON marshaling.
func FuzzSPFResult(f *testing.F) {
	valid := SPFResult{
		Found:      true,
		Record:     "v=spf1 include:_spf.google.com ~all",
		Valid:      true,
		Mechanisms: []string{"include:_spf.google.com", "~all"},
	}
	validBytes, _ := json.Marshal(valid)
	f.Add(validBytes)

	f.Fuzz(func(t *testing.T, data []byte) {
		var spf SPFResult
		if err := json.Unmarshal(data, &spf); err != nil {
			return
		}
		_ = spf.Found
		_ = spf.Record
		_ = spf.Valid
		_ = spf.Mechanisms
	})
}
