// SPDX-License-Identifier: AGPL-3.0-only
package api

import (
	"fmt"
	"net/mail"
	"net/url"
	"regexp"
	"strings"
	"time"
	_ "time/tzdata"
	"unicode"
	"unicode/utf8"
)

// ClientContact holds 1 named point of contact for a Client (B-056 section 2).
type ClientContact struct {
	Name  string `json:"name"`
	Role  string `json:"role"`
	Email string `json:"email"`
	Phone string `json:"phone"`
}

// ClientContacts groups primary, technical, and billing contacts for a Client.
type ClientContacts struct {
	Primary   ClientContact `json:"primary"`
	Technical ClientContact `json:"technical"`
	Billing   ClientContact `json:"billing"`
}

var (
	nzbnDigitsRe   = regexp.MustCompile(`^[0-9]{13}$`)
	ianaTimezoneRe = regexp.MustCompile(`^[A-Za-z0-9_+/.-]{1,64}$`)
)

func syncClientPrimaryContact(c *Client) {
	if c.Contacts.Primary.Name == "" && c.ContactPerson != "" {
		c.Contacts.Primary.Name = c.ContactPerson
	} else if c.Contacts.Primary.Name != "" {
		c.ContactPerson = c.Contacts.Primary.Name
	}
	if c.Contacts.Primary.Email == "" && c.ContactEmail != "" {
		c.Contacts.Primary.Email = c.ContactEmail
	} else if c.Contacts.Primary.Email != "" {
		c.ContactEmail = c.Contacts.Primary.Email
	}
	if c.Timezone == "" {
		c.Timezone = "Pacific/Auckland"
	}
	if c.Tags == nil {
		c.Tags = []string{}
	}
}

func validateStrictSingleLine(label, raw string, minRunes, maxRunes int) (string, error) {
	v := strings.TrimSpace(raw)
	for _, r := range v {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return "", fmt.Errorf("%s contains invalid control characters", label)
		}
	}
	n := utf8.RuneCountInString(v)
	if n < minRunes {
		if minRunes == 1 {
			return "", fmt.Errorf("%s is required", label)
		}
		return "", fmt.Errorf("%s must be at least %d characters", label, minRunes)
	}
	if n > maxRunes {
		return "", fmt.Errorf("%s must be at most %d characters", label, maxRunes)
	}
	return v, nil
}

func validateStrictMultiLine(label, raw string, maxRunes int) (string, error) {
	v := strings.ReplaceAll(raw, "\r\n", "\n")
	v = strings.ReplaceAll(v, "\r", "\n")
	v = strings.TrimSpace(v)
	for _, r := range v {
		if r == '\n' {
			continue
		}
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return "", fmt.Errorf("%s contains invalid control characters", label)
		}
	}
	if utf8.RuneCountInString(v) > maxRunes {
		return "", fmt.Errorf("%s must be at most %d characters", label, maxRunes)
	}
	return v, nil
}

func validateStrictEmail(label, raw string) (string, error) {
	v := strings.TrimSpace(raw)
	if v == "" {
		return "", nil
	}
	if len(v) > 254 || strings.ContainsAny(v, " \t\r\n<>\"'") {
		return "", fmt.Errorf("%s must be a valid email address", label)
	}
	for _, r := range v {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return "", fmt.Errorf("%s must be a valid email address", label)
		}
	}
	parsed, err := mail.ParseAddress(v)
	if err != nil || parsed.Address != v {
		return "", fmt.Errorf("%s must be a valid email address", label)
	}
	at := strings.IndexByte(v, '@')
	if at <= 0 || at != strings.LastIndexByte(v, '@') || at >= len(v)-3 {
		return "", fmt.Errorf("%s must be a valid email address", label)
	}
	domain := v[at+1:]
	if strings.HasPrefix(domain, ".") || strings.HasSuffix(domain, ".") || !strings.Contains(domain, ".") || strings.Contains(domain, "..") {
		return "", fmt.Errorf("%s must be a valid email address", label)
	}
	return v, nil
}

func validateStrictPhone(label, raw string) (string, error) {
	v := strings.TrimSpace(raw)
	if v == "" {
		return "", nil
	}
	if utf8.RuneCountInString(v) > 40 {
		return "", fmt.Errorf("%s must be at most 40 characters", label)
	}
	for _, r := range v {
		switch {
		case r >= '0' && r <= '9':
		case r == ' ' || r == '+' || r == '-' || r == '(' || r == ')' || r == '.' || r == 'x' || r == 'X':
		default:
			return "", fmt.Errorf("%s contains invalid phone characters", label)
		}
	}
	return v, nil
}

func validateStrictNZBN(raw string) (string, error) {
	v := strings.TrimSpace(raw)
	if v == "" {
		return "", nil
	}
	compact := strings.ReplaceAll(strings.ReplaceAll(v, " ", ""), "-", "")
	if !nzbnDigitsRe.MatchString(compact) {
		return "", fmt.Errorf("nzbn must be 13 digits")
	}
	return compact, nil
}

func validateStrictWebsite(raw string) (string, error) {
	v := strings.TrimSpace(raw)
	if v == "" {
		return "", nil
	}
	if len(v) > 254 || utf8.RuneCountInString(v) > 254 {
		return "", fmt.Errorf("website must be at most 254 characters")
	}
	for _, r := range v {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || unicode.IsSpace(r) {
			return "", fmt.Errorf("website must be a valid http or https URL")
		}
	}
	u, err := url.Parse(v)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || u.User != nil {
		return "", fmt.Errorf("website must be a valid http or https URL")
	}
	return v, nil
}

func validateStrictTimezone(raw string) (string, error) {
	v := strings.TrimSpace(raw)
	if v == "" {
		return "Pacific/Auckland", nil
	}
	if !ianaTimezoneRe.MatchString(v) || strings.Contains(v, "..") {
		return "", fmt.Errorf("timezone must be a valid IANA time zone")
	}
	if _, err := time.LoadLocation(v); err != nil {
		return "", fmt.Errorf("timezone must be a valid IANA time zone")
	}
	return v, nil
}

func validateStrictStartDate(raw string) (string, error) {
	v := strings.TrimSpace(raw)
	if v == "" {
		return "", nil
	}
	if len(v) != 10 {
		return "", fmt.Errorf("start_date must be YYYY-MM-DD")
	}
	t, err := time.Parse("2006-01-02", v)
	if err != nil || t.Format("2006-01-02") != v {
		return "", fmt.Errorf("start_date must be YYYY-MM-DD")
	}
	return v, nil
}

func validateStrictTags(raw []string) ([]string, error) {
	if len(raw) == 0 {
		return []string{}, nil
	}
	if len(raw) > 32 {
		return nil, fmt.Errorf("tags may contain at most 32 items")
	}
	seen := make(map[string]bool, len(raw))
	out := make([]string, 0, len(raw))
	for _, item := range raw {
		v, err := validateStrictSingleLine("tag", item, 1, 40)
		if err != nil {
			return nil, err
		}
		key := strings.ToLower(v)
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, v)
	}
	return out, nil
}

func validateStrictContact(prefix string, in ClientContact) (ClientContact, error) {
	name, err := validateStrictSingleLine(prefix+" contact name", in.Name, 0, 128)
	if err != nil {
		return ClientContact{}, err
	}
	role, err := validateStrictSingleLine(prefix+" contact role", in.Role, 0, 128)
	if err != nil {
		return ClientContact{}, err
	}
	email, err := validateStrictEmail(prefix+" contact email", in.Email)
	if err != nil {
		return ClientContact{}, err
	}
	phone, err := validateStrictPhone(prefix+" contact phone", in.Phone)
	if err != nil {
		return ClientContact{}, err
	}
	return ClientContact{Name: name, Role: role, Email: email, Phone: phone}, nil
}

type clientContactPatch struct {
	Name  *string `json:"name,omitempty"`
	Role  *string `json:"role,omitempty"`
	Email *string `json:"email,omitempty"`
	Phone *string `json:"phone,omitempty"`
}

type clientContactsPatch struct {
	Primary   *clientContactPatch `json:"primary,omitempty"`
	Technical *clientContactPatch `json:"technical,omitempty"`
	Billing   *clientContactPatch `json:"billing,omitempty"`
}

func applyContactPatch(cur *ClientContact, p *clientContactPatch) {
	if p == nil {
		return
	}
	if p.Name != nil {
		cur.Name = *p.Name
	}
	if p.Role != nil {
		cur.Role = *p.Role
	}
	if p.Email != nil {
		cur.Email = *p.Email
	}
	if p.Phone != nil {
		cur.Phone = *p.Phone
	}
}
