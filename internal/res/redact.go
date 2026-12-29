// SPDX-License-Identifier: AGPL-3.0-only
package res

import (
	"fmt"
	"net/url"
	"regexp"
	"strings"
)

// FormatRedacted returns the canonical schema/res.md section 6 placeholder
// for a redacted secret of the given kind and raw byte length.
func FormatRedacted(kind string, rawLen int) string {
	return fmt.Sprintf("[REDACTED:%s:len=%d]", kind, rawLen)
}

var (
	// PEM private key blocks.
	rePrivateKey = regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----`)

	// URLs with embedded userinfo credentials: scheme://user:pass@host
	reURLCreds = regexp.MustCompile(`(?i)\b([a-z][a-z0-9+.-]*://)([^/\s@:]+:[^/\s@]+)@`)

	// HTTP Authorization header or Bearer/Basic scheme values.
	reBearerAuth = regexp.MustCompile(`(?i)\b(Bearer)\s+([A-Za-z0-9._~+/=-]{8,})`)
	reBasicAuth  = regexp.MustCompile(`(?i)\b(Basic)\s+([A-Za-z0-9+/=-]{8,})`)
	reAuthHeader = regexp.MustCompile(`(?i)\b(Authorization\s*:\s*)([^\r\n"';]{8,})`)

	// JWTs and known provider API key formats.
	reJWT         = regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b`)
	reKnownAPIKey = regexp.MustCompile(`\b(?:ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|gho_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|xox[baprs]-[A-Za-z0-9-]{16,}|sk-[A-Za-z0-9_-]{20,})\b`)

	// Connection string secret pairs separated by semicolons.
	reConnString = regexp.MustCompile(`(?i)\b(Password|Pwd|AccountKey|SharedAccessKey|ClientSecret|Secret|AccessKey)(\s*=\s*)("[^"]*"|'[^']*'|[^;\s"']+)`)

	// CLI flags carrying passwords, tokens, secrets or API keys.
	reSecretFlag = regexp.MustCompile(`(?i)((?:--|-|/)(?:password|passwd|pass|pwd|secret|client-secret|token|access-token|auth-token|api-key|apikey|private-key|key))(\s*[:=]\s*|\s+)("[^"]*"|'[^']*'|[^\s"']+)`)

	// Short password flag /p:value or -p:value or -p=value.
	reShortPassFlag = regexp.MustCompile(`(?i)(^|\s)([-/]p)([:=])("[^"]*"|'[^']*'|[^\s"']+)`)
)

// RedactCommandLine scans a command line, decoded command, or persistence
// target for secret shaped values per schema/res.md section 6 and replaces
// each match with [REDACTED:<kind>:len=<n>]. It never blanket redacts raw
// base64 or hex payloads.
func RedactCommandLine(raw string) (string, bool) {
	if raw == "" {
		return "", false
	}

	s, _ := TruncateUTF8(raw, MaxRawRedactInput)
	changed := false

	// 1. PEM private key blocks.
	s = rePrivateKey.ReplaceAllStringFunc(s, func(match string) string {
		changed = true
		return FormatRedacted("private_key", len(match))
	})

	// 2. Embedded credentials in URLs (scheme://user:pass@host).
	s = replaceSubmatch(reURLCreds, s, func(sub []string) (string, bool) {
		cred := sub[2]
		if strings.HasPrefix(cred, "[REDACTED:") {
			return sub[0], false
		}
		return sub[1] + FormatRedacted("url_cred", len(cred)) + "@", true
	}, &changed)

	// 3. Bearer, Basic and generic Authorization values.
	s = replaceSubmatch(reBearerAuth, s, func(sub []string) (string, bool) {
		val := sub[2]
		if strings.HasPrefix(val, "[REDACTED:") {
			return sub[0], false
		}
		return sub[1] + " " + FormatRedacted("bearer", len(val)), true
	}, &changed)

	s = replaceSubmatch(reBasicAuth, s, func(sub []string) (string, bool) {
		val := sub[2]
		if strings.HasPrefix(val, "[REDACTED:") {
			return sub[0], false
		}
		return sub[1] + " " + FormatRedacted("basic", len(val)), true
	}, &changed)

	s = replaceSubmatch(reAuthHeader, s, func(sub []string) (string, bool) {
		val := strings.TrimSpace(sub[2])
		lowerVal := strings.ToLower(val)
		if val == "" || strings.HasPrefix(val, "[REDACTED:") ||
			strings.HasPrefix(lowerVal, "bearer ") || strings.HasPrefix(lowerVal, "basic ") {
			return sub[0], false
		}
		return sub[1] + FormatRedacted("authorization", len(val)), true
	}, &changed)

	// 4. JWTs and known provider API key formats.
	s = reJWT.ReplaceAllStringFunc(s, func(match string) string {
		changed = true
		return FormatRedacted("jwt", len(match))
	})

	s = reKnownAPIKey.ReplaceAllStringFunc(s, func(match string) string {
		changed = true
		return FormatRedacted("api_key", len(match))
	})

	// 5. Connection string key=value pairs.
	s = replaceSubmatch(reConnString, s, func(sub []string) (string, bool) {
		val := unquoteSecret(sub[3])
		if strings.HasPrefix(val, "[REDACTED:") {
			return sub[0], false
		}
		kind := classifySecretName(sub[1])
		return sub[1] + sub[2] + FormatRedacted(kind, len(val)), true
	}, &changed)

	// 6. CLI password, token, secret and API key arguments.
	s = replaceSubmatch(reSecretFlag, s, func(sub []string) (string, bool) {
		val := unquoteSecret(sub[3])
		if strings.HasPrefix(val, "[REDACTED:") {
			return sub[0], false
		}
		kind := classifySecretName(sub[1])
		return sub[1] + sub[2] + FormatRedacted(kind, len(val)), true
	}, &changed)

	// 7. Short password flags (/p:secret, -p:secret, -p=secret).
	s = replaceSubmatch(reShortPassFlag, s, func(sub []string) (string, bool) {
		val := unquoteSecret(sub[4])
		if strings.HasPrefix(val, "[REDACTED:") {
			return sub[0], false
		}
		return sub[1] + sub[2] + sub[3] + FormatRedacted("password", len(val)), true
	}, &changed)

	// 8. PowerShell ConvertTo-SecureString ... -AsPlainText arguments.
	if next, did := redactConvertToSecureString(s); did {
		s = next
		changed = true
	}

	// 9. Positional passwords in Windows net user / net use commands.
	if next, did := redactNetCommands(s); did {
		s = next
		changed = true
	}

	return s, changed
}

type spanToken struct {
	start int
	end   int
	raw   string
}

type replacement struct {
	start int
	end   int
	text  string
}

// applyReplacements applies non-overlapping byte span replacements sorted in
// ascending start order.
func applyReplacements(s string, reps []replacement) string {
	if len(reps) == 0 {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	pos := 0
	for _, r := range reps {
		if r.start < pos || r.end > len(s) {
			continue
		}
		b.WriteString(s[pos:r.start])
		b.WriteString(r.text)
		pos = r.end
	}
	b.WriteString(s[pos:])
	return b.String()
}

// splitCommandSegments splits s on unquoted shell command separators
// (;, |, &, \r, \n, (, )) returning byte ranges of each segment.
func splitCommandSegments(s string) [][2]int {
	var segs [][2]int
	start := 0
	var quote byte
	for i := 0; i < len(s); i++ {
		c := s[i]
		if quote != 0 {
			if c == quote {
				quote = 0
			}
			continue
		}
		if c == '"' || c == '\'' {
			quote = c
			continue
		}
		if c == ';' || c == '|' || c == '&' || c == '\r' || c == '\n' || c == '(' || c == ')' {
			if i > start {
				segs = append(segs, [2]int{start, i})
			}
			start = i + 1
		}
	}
	if start < len(s) {
		segs = append(segs, [2]int{start, len(s)})
	}
	return segs
}

// scanTokens tokenises a command segment into whitespace-separated tokens while
// keeping quoted strings intact and recording exact byte offsets in s.
func scanTokens(s string, segStart, segEnd int) []spanToken {
	var tokens []spanToken
	i := segStart
	for i < segEnd {
		for i < segEnd && (s[i] == ' ' || s[i] == '\t') {
			i++
		}
		if i >= segEnd {
			break
		}
		tokStart := i
		var quote byte
		for i < segEnd {
			c := s[i]
			if quote != 0 {
				if c == quote {
					quote = 0
				}
				i++
				continue
			}
			if c == ' ' || c == '\t' {
				break
			}
			if c == '"' || c == '\'' {
				quote = c
			}
			i++
		}
		tokens = append(tokens, spanToken{
			start: tokStart,
			end:   i,
			raw:   s[tokStart:i],
		})
	}
	return tokens
}

// redactConvertToSecureString redacts the plaintext string argument passed
// before or after -AsPlainText in PowerShell ConvertTo-SecureString invocations.
func redactConvertToSecureString(s string) (string, bool) {
	if !strings.Contains(strings.ToLower(s), "convertto-securestring") {
		return s, false
	}

	var reps []replacement
	for _, seg := range splitCommandSegments(s) {
		tokens := scanTokens(s, seg[0], seg[1])
		cmdIdx := -1
		hasAsPlainText := false
		for i, tok := range tokens {
			lower := strings.ToLower(unquoteSecret(tok.raw))
			if cmdIdx < 0 && lower == "convertto-securestring" {
				cmdIdx = i
				continue
			}
			if cmdIdx >= 0 && (lower == "-asplaintext" || strings.HasPrefix(lower, "-asplaintext:")) {
				hasAsPlainText = true
			}
		}
		if cmdIdx < 0 || !hasAsPlainText {
			continue
		}

		// Inspect arguments following ConvertTo-SecureString.
		// Prefer explicit -String <val> or -String:<val>; otherwise redact the
		// first positional non-flag, non-variable string argument anywhere
		// before or after -AsPlainText.
		explicitFound := false
		for i := cmdIdx + 1; i < len(tokens); i++ {
			lower := strings.ToLower(tokens[i].raw)
			if strings.HasPrefix(lower, "-string:") {
				valRaw := tokens[i].raw[len("-string:"):]
				val := unquoteSecret(valRaw)
				if val != "" && !strings.HasPrefix(val, "$") && !strings.HasPrefix(val, "[REDACTED:") {
					reps = append(reps, replacement{
						start: tokens[i].start + len("-string:"),
						end:   tokens[i].end,
						text:  FormatRedacted("password", len(val)),
					})
					explicitFound = true
				}
				break
			}
			if lower == "-string" && i+1 < len(tokens) {
				val := unquoteSecret(tokens[i+1].raw)
				if val != "" && !strings.HasPrefix(val, "$") && !strings.HasPrefix(val, "[REDACTED:") {
					reps = append(reps, replacement{
						start: tokens[i+1].start,
						end:   tokens[i+1].end,
						text:  FormatRedacted("password", len(val)),
					})
					explicitFound = true
				}
				break
			}
		}
		if explicitFound {
			continue
		}

		for i := cmdIdx + 1; i < len(tokens); i++ {
			raw := tokens[i].raw
			lower := strings.ToLower(raw)
			if strings.HasPrefix(lower, "-") {
				// Skip switches that take a separate non-secret value (e.g. -Key, -SecureKey).
				if lower == "-key" || lower == "-securekey" {
					i++
				}
				continue
			}
			val := unquoteSecret(raw)
			if val == "" || strings.HasPrefix(val, "$") || strings.HasPrefix(val, "[REDACTED:") {
				continue
			}
			reps = append(reps, replacement{
				start: tokens[i].start,
				end:   tokens[i].end,
				text:  FormatRedacted("password", len(val)),
			})
			break
		}
	}

	if len(reps) == 0 {
		return s, false
	}
	return applyReplacements(s, reps), true
}

// isNetExecutable reports whether token refers to Windows net or net1.
func isNetExecutable(tok string) bool {
	u := strings.ToLower(unquoteSecret(tok))
	if idx := strings.LastIndexAny(u, `\/`); idx >= 0 {
		u = u[idx+1:]
	}
	return u == "net" || u == "net.exe" || u == "net1" || u == "net1.exe"
}

func isDriveOrWildcard(tok string) bool {
	u := unquoteSecret(tok)
	if u == "*" {
		return true
	}
	return len(u) == 2 && ((u[0] >= 'A' && u[0] <= 'Z') || (u[0] >= 'a' && u[0] <= 'z')) && u[1] == ':'
}

func isUNCPath(tok string) bool {
	u := unquoteSecret(tok)
	return strings.HasPrefix(u, `\\`) && len(u) > 2
}

// redactNetCommands redacts positional passwords in Windows `net user <name> <pass>`
// and `net use [dev|*] <\\server\share> <pass>` invocations.
func redactNetCommands(s string) (string, bool) {
	lowerAll := strings.ToLower(s)
	if !strings.Contains(lowerAll, "net") {
		return s, false
	}

	var reps []replacement
	for _, seg := range splitCommandSegments(s) {
		tokens := scanTokens(s, seg[0], seg[1])
		for i := 0; i+1 < len(tokens); i++ {
			if !isNetExecutable(tokens[i].raw) {
				continue
			}
			subCmd := strings.ToLower(unquoteSecret(tokens[i+1].raw))
			pwIdx := -1

			switch subCmd {
			case "user":
				// net user <name> <password> [/add ...]
				if i+3 < len(tokens) {
					nameTok := unquoteSecret(tokens[i+2].raw)
					if nameTok != "" && !strings.HasPrefix(nameTok, "/") {
						pwIdx = i + 3
					}
				}
			case "use":
				// net use [Z: | *] \\server\share <password> [/user:...]
				if i+4 < len(tokens) && isDriveOrWildcard(tokens[i+2].raw) && isUNCPath(tokens[i+3].raw) {
					pwIdx = i + 4
				} else if i+3 < len(tokens) && isUNCPath(tokens[i+2].raw) {
					pwIdx = i + 3
				}
			}

			if pwIdx < 0 || pwIdx >= len(tokens) {
				continue
			}

			candRaw := tokens[pwIdx].raw
			cand := unquoteSecret(candRaw)
			if cand == "" || cand == "*" || strings.HasPrefix(cand, "/") || strings.HasPrefix(cand, "[REDACTED:") {
				continue
			}
			// Avoid touching a separate CLI flag whose secret value was already redacted (e.g. "-Password [REDACTED:...]").
			if strings.HasPrefix(cand, "-") && pwIdx+1 < len(tokens) && strings.HasPrefix(unquoteSecret(tokens[pwIdx+1].raw), "[REDACTED:") {
				continue
			}

			reps = append(reps, replacement{
				start: tokens[pwIdx].start,
				end:   tokens[pwIdx].end,
				text:  FormatRedacted("password", len(cand)),
			})
			break
		}
	}

	if len(reps) == 0 {
		return s, false
	}
	return applyReplacements(s, reps), true
}

func replaceSubmatch(re *regexp.Regexp, input string, fn func([]string) (string, bool), changed *bool) string {
	return re.ReplaceAllStringFunc(input, func(match string) string {
		sub := re.FindStringSubmatch(match)
		if len(sub) == 0 {
			return match
		}
		repl, ok := fn(sub)
		if ok {
			*changed = true
		}
		return repl
	})
}

func unquoteSecret(v string) string {
	if len(v) >= 2 && ((v[0] == '"' && v[len(v)-1] == '"') || (v[0] == '\'' && v[len(v)-1] == '\'')) {
		return v[1 : len(v)-1]
	}
	return v
}

func classifySecretName(flag string) string {
	lower := strings.ToLower(strings.TrimLeft(flag, "-/"))
	switch {
	case strings.Contains(lower, "pass") || lower == "pwd":
		return "password"
	case strings.Contains(lower, "token"):
		return "token"
	case strings.Contains(lower, "api") || strings.Contains(lower, "key"):
		return "api_key"
	default:
		return "secret"
	}
}

// SanitizeOriginURL strips userinfo credentials, query strings and fragments
// from a Zone.Identifier origin URL, retaining scheme, host, port and path
// only per schema/res.md section 4.2 and 6. Returns an empty string if the
// URL cannot be parsed or does not carry an http, https or ftp scheme.
func SanitizeOriginURL(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	u, err := url.Parse(trimmed)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return ""
	}
	scheme := strings.ToLower(u.Scheme)
	switch scheme {
	case "http", "https", "ftp":
	default:
		return ""
	}
	clean := url.URL{
		Scheme: scheme,
		Host:   u.Host,
		Path:   u.Path,
	}
	return clean.String()
}
