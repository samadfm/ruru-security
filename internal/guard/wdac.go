// SPDX-License-Identifier: AGPL-3.0-only
package guard

import (
	"encoding/xml"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
)

// Sentinel errors for WDAC supplemental policies.
var (
	ErrInvalidHashBlock     = errors.New("WDAC hash block requires valid 64-char lowercase hex SHA-256")
	ErrInvalidPublisherID   = errors.New("WDAC publisher rule requires valid certificate thumbprint (40 hex chars)")
	ErrInvalidPathRule      = errors.New("WDAC path rule requires non-empty path")
	ErrInvalidAllowListType = errors.New("allow list type must be publisher, path, or hash")
	ErrAllowListDuplicate   = errors.New("allow list entry already exists")
)

const (
	// RuruWDACPolicyNamespace is the official Windows Code Integrity SiPolicy schema.
	RuruWDACPolicyNamespace = "urn:schemas-microsoft-com:sipolicy"
	// DefaultWDACBasePolicyID is the GUID slot for the supplemental policy's base policy.
	DefaultWDACBasePolicyID = "{A244370E-44C9-4C06-B551-F6016E563076}"
	// DefaultWDACPolicyID identifies Ruru's supplemental policy.
	DefaultWDACPolicyID = "{8E7A9C11-4F21-4D5E-A132-0C88F7E41010}"
)

var (
	reThumbprint40 = regexp.MustCompile(`^[0-9a-fA-F]{40}$`)
)

// AllowListType represents the type of an allow list entry.
type AllowListType string

const (
	AllowListPublisher AllowListType = "publisher"
	AllowListPath      AllowListType = "path"
	AllowListHash      AllowListType = "hash"
)

// AllowListEntry represents one allow list entry in the WDAC supplemental policy.
type AllowListEntry struct {
	Type         AllowListType `json:"type"`
	Value        string        `json:"value"`
	FriendlyName string        `json:"friendly_name"`
}

// HashBlockEntry represents one blocked executable SHA-256 hash in the WDAC
// supplemental policy.
type HashBlockEntry struct {
	SHA256       string `json:"sha256"`
	FriendlyName string `json:"friendly_name"`
}

// WDACPolicyBuilder manages an in-memory set of blocked SHA-256 hashes and
// allow list entries, and serializes a clean Windows Defender Application Control
// (WDAC) supplemental policy XML document with add/remove (undo) support.
type WDACPolicyBuilder struct {
	PolicyID     string
	BasePolicyID string
	VersionEx    string
	hashes       map[string]HashBlockEntry
	allows       map[string]AllowListEntry // key is type:value
}

// NewWDACPolicyBuilder creates a WDACPolicyBuilder with Ruru's default policy GUIDs.
func NewWDACPolicyBuilder() *WDACPolicyBuilder {
	return &WDACPolicyBuilder{
		PolicyID:     DefaultWDACPolicyID,
		BasePolicyID: DefaultWDACBasePolicyID,
		VersionEx:    "10.0.0.1",
		hashes:       make(map[string]HashBlockEntry),
		allows:       make(map[string]AllowListEntry),
	}
}

// AddHashBlock validates and adds a SHA-256 deny rule.
func (w *WDACPolicyBuilder) AddHashBlock(sha256Hex, friendlyName string) error {
	h := strings.ToLower(strings.TrimSpace(sha256Hex))
	if !reHexSHA256.MatchString(h) {
		return fmt.Errorf("%w: %q", ErrInvalidHashBlock, sha256Hex)
	}
	name := strings.TrimSpace(friendlyName)
	if name == "" {
		name = "Ruru blocked hash " + h[:12]
	}
	w.hashes[h] = HashBlockEntry{
		SHA256:       h,
		FriendlyName: name,
	}
	return nil
}

// RemoveHashBlock removes a previously added SHA-256 deny rule (undo).
func (w *WDACPolicyBuilder) RemoveHashBlock(sha256Hex string) bool {
	h := strings.ToLower(strings.TrimSpace(sha256Hex))
	if _, ok := w.hashes[h]; !ok {
		return false
	}
	delete(w.hashes, h)
	return true
}

// AddAllow adds an allow list entry (publisher, path, or hash).
func (w *WDACPolicyBuilder) AddAllow(entry AllowListEntry) error {
	entry.Type = AllowListType(strings.ToLower(strings.TrimSpace(string(entry.Type))))
	entry.Value = strings.TrimSpace(entry.Value)
	entry.FriendlyName = strings.TrimSpace(entry.FriendlyName)

	switch entry.Type {
	case AllowListPublisher:
		if !reThumbprint40.MatchString(entry.Value) {
			return fmt.Errorf("%w: %q", ErrInvalidPublisherID, entry.Value)
		}
		entry.Value = strings.ToUpper(entry.Value)
	case AllowListPath:
		if entry.Value == "" {
			return fmt.Errorf("%w: %q", ErrInvalidPathRule, entry.Value)
		}
	case AllowListHash:
		if !reHexSHA256.MatchString(strings.ToLower(entry.Value)) {
			return fmt.Errorf("%w: %q", ErrInvalidHashBlock, entry.Value)
		}
		entry.Value = strings.ToLower(entry.Value)
	default:
		return fmt.Errorf("%w: %q", ErrInvalidAllowListType, entry.Type)
	}

	if entry.FriendlyName == "" {
		switch entry.Type {
		case AllowListPublisher:
			entry.FriendlyName = "Ruru allowed publisher " + entry.Value[:12]
		case AllowListPath:
			entry.FriendlyName = "Ruru allowed path " + entry.Value
			if len(entry.FriendlyName) > 60 {
				entry.FriendlyName = entry.FriendlyName[:57] + "..."
			}
		case AllowListHash:
			entry.FriendlyName = "Ruru allowed hash " + entry.Value[:12]
		}
	}

	key := string(entry.Type) + ":" + entry.Value
	if _, exists := w.allows[key]; exists {
		return fmt.Errorf("%w: %s", ErrAllowListDuplicate, key)
	}
	w.allows[key] = entry
	return nil
}

// RemoveAllow removes a previously added allow list entry.
func (w *WDACPolicyBuilder) RemoveAllow(entryType AllowListType, value string) bool {
	key := string(strings.ToLower(string(entryType))) + ":" + strings.TrimSpace(value)
	if _, ok := w.allows[key]; !ok {
		return false
	}
	delete(w.allows, key)
	return true
}

// HashCount returns the number of active blocked SHA-256 hashes.
func (w *WDACPolicyBuilder) HashCount() int {
	return len(w.hashes)
}

// AllowCount returns the number of active allow list entries.
func (w *WDACPolicyBuilder) AllowCount() int {
	return len(w.allows)
}

type siPolicyXML struct {
	XMLName      xml.Name       `xml:"SiPolicy"`
	Xmlns        string         `xml:"xmlns,attr"`
	PolicyType   string         `xml:"PolicyType,attr"`
	VersionEx    string         `xml:"VersionEx"`
	PolicyID     string         `xml:"PolicyID"`
	BasePolicyID string         `xml:"BasePolicyID"`
	FileRules    siFileRulesXML `xml:"FileRules"`
	SigningScen  siSignScenWrap `xml:"SigningScenarios"`
}

type siFileRulesXML struct {
	Deny  []siDenyRuleXML  `xml:"Deny"`
	Allow []siAllowRuleXML `xml:"Allow"`
}

type siDenyRuleXML struct {
	ID           string `xml:"ID,attr"`
	FriendlyName string `xml:"FriendlyName,attr"`
	Hash         string `xml:"Hash,attr"`
}

type siAllowRuleXML struct {
	ID           string       `xml:"ID,attr"`
	FriendlyName string       `xml:"FriendlyName,attr"`
	Hash         string       `xml:"Hash,omitempty"`
	Signer       *siSignerXML `xml:"Signer,omitempty"`
	Path         string       `xml:"Path,omitempty"`
}

type siSignerXML struct {
	CertRoot string `xml:"CertRoot,attr"`
	CertLeaf string `xml:"CertLeaf,attr"`
}

type siSignScenWrap struct {
	Scenarios []siSignScenarioXML `xml:"SigningScenario"`
}

type siSignScenarioXML struct {
	Value        string         `xml:"Value,attr"`
	ID           string         `xml:"ID,attr"`
	FriendlyName string         `xml:"FriendlyName,attr"`
	FileRuleRefs siFileRuleRefs `xml:"ProductSigners>FileRulesRef"`
	RuleOptions  []string       `xml:"RuleOption,omitempty"`
}

type siFileRuleRefs struct {
	Refs []siFileRuleRefXML `xml:"FileRuleRef"`
}

type siFileRuleRefXML struct {
	RuleID string `xml:"RuleID,attr"`
}

// RenderXML marshals the current SHA-256 deny rules and allow list entries into
// a deterministic WDAC Supplemental SiPolicy XML document.
// If auditMode is true, the signing scenarios include Enabled:Audit Mode rule options
// to explicitly set audit mode instead of relying on the base policy.
func (w *WDACPolicyBuilder) RenderXML(auditMode bool) ([]byte, error) {
	// Sort hashes for deterministic output
	hashKeys := make([]string, 0, len(w.hashes))
	for h := range w.hashes {
		hashKeys = append(hashKeys, h)
	}
	sort.Strings(hashKeys)

	// Sort allows for deterministic output
	allowKeys := make([]string, 0, len(w.allows))
	for k := range w.allows {
		allowKeys = append(allowKeys, k)
	}
	sort.Strings(allowKeys)

	denies := make([]siDenyRuleXML, 0, len(hashKeys))
	denyRefs := make([]siFileRuleRefXML, 0, len(hashKeys))
	allows := make([]siAllowRuleXML, 0, len(allowKeys))
	publisherRefs := make([]siFileRuleRefXML, 0)
	pathRefs := make([]siFileRuleRefXML, 0)
	hashAllowRefs := make([]siFileRuleRefXML, 0)

	// Build deny rules (hash blocks)
	for i, h := range hashKeys {
		entry := w.hashes[h]
		ruleID := fmt.Sprintf("ID_DENY_RURU_%04d", i+1)
		denies = append(denies, siDenyRuleXML{
			ID:           ruleID,
			FriendlyName: entry.FriendlyName,
			Hash:         strings.ToUpper(entry.SHA256),
		})
		denyRefs = append(denyRefs, siFileRuleRefXML{RuleID: ruleID})
	}

	// Build allow rules
	for i, k := range allowKeys {
		entry := w.allows[k]
		ruleID := fmt.Sprintf("ID_ALLOW_RURU_%04d", i+1)
		var allowRule siAllowRuleXML
		switch entry.Type {
		case AllowListPublisher:
			allowRule = siAllowRuleXML{
				ID:           ruleID,
				FriendlyName: entry.FriendlyName,
				Signer: &siSignerXML{
					CertRoot: entry.Value, // thumbprint as CertRoot
					CertLeaf: entry.Value,
				},
			}
			publisherRefs = append(publisherRefs, siFileRuleRefXML{RuleID: ruleID})
		case AllowListPath:
			allowRule = siAllowRuleXML{
				ID:           ruleID,
				FriendlyName: entry.FriendlyName,
				Path:         entry.Value,
			}
			pathRefs = append(pathRefs, siFileRuleRefXML{RuleID: ruleID})
		case AllowListHash:
			allowRule = siAllowRuleXML{
				ID:           ruleID,
				FriendlyName: entry.FriendlyName,
				Hash:         strings.ToUpper(entry.Value),
			}
			hashAllowRefs = append(hashAllowRefs, siFileRuleRefXML{RuleID: ruleID})
		}
		allows = append(allows, allowRule)
	}

	// Build signing scenarios with optional audit mode rule option
	ruleOptions := []string{}
	if auditMode {
		ruleOptions = []string{"Enabled:Audit Mode"}
	}

	scenarios := []siSignScenarioXML{
		{
			// User mode hash block (deny)
			Value:        "12",
			ID:           "ID_SIGNINGSCENARIO_WINDOWS_USERMODE",
			FriendlyName: "Ruru User Mode Hash Block",
			FileRuleRefs: siFileRuleRefs{Refs: denyRefs},
			RuleOptions:  ruleOptions,
		},
	}

	// Add allow scenarios if we have allow rules
	if len(publisherRefs) > 0 {
		scenarios = append(scenarios, siSignScenarioXML{
			Value:        "13", // User mode signer allow
			ID:           "ID_SIGNINGSCENARIO_WINDOWS_USERMODE_SIGNER_ALLOW",
			FriendlyName: "Ruru User Mode Publisher Allow",
			FileRuleRefs: siFileRuleRefs{Refs: publisherRefs},
			RuleOptions:  ruleOptions,
		})
	}
	if len(pathRefs) > 0 {
		scenarios = append(scenarios, siSignScenarioXML{
			Value:        "13",
			ID:           "ID_SIGNINGSCENARIO_WINDOWS_USERMODE_PATH_ALLOW",
			FriendlyName: "Ruru User Mode Path Allow",
			FileRuleRefs: siFileRuleRefs{Refs: pathRefs},
			RuleOptions:  ruleOptions,
		})
	}
	if len(hashAllowRefs) > 0 {
		scenarios = append(scenarios, siSignScenarioXML{
			Value:        "12",
			ID:           "ID_SIGNINGSCENARIO_WINDOWS_USERMODE_HASH_ALLOW",
			FriendlyName: "Ruru User Mode Hash Allow",
			FileRuleRefs: siFileRuleRefs{Refs: hashAllowRefs},
			RuleOptions:  ruleOptions,
		})
	}

	doc := siPolicyXML{
		Xmlns:        RuruWDACPolicyNamespace,
		PolicyType:   "Supplemental Policy",
		VersionEx:    w.VersionEx,
		PolicyID:     w.PolicyID,
		BasePolicyID: w.BasePolicyID,
		FileRules:    siFileRulesXML{Deny: denies, Allow: allows},
		SigningScen:  siSignScenWrap{Scenarios: scenarios},
	}

	out, err := xml.MarshalIndent(doc, "", "  ")
	if err != nil {
		return nil, err
	}
	return append([]byte(xml.Header), out...), nil
}
