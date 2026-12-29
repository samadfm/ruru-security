// SPDX-License-Identifier: AGPL-3.0-only
package res

import (
	"encoding/base64"
	"encoding/binary"
	"regexp"
	"strings"
	"unicode/utf16"
)

// Matches PowerShell -EncodedCommand and valid prefix abbreviations (-e, -ec,
// -en, -enc, ... -encodedcommand) using '-' or '/'.
var rePSEncodedFlag = regexp.MustCompile(`(?i)(?:^|\s)[-/](e|ec|en|enc|enco|encod|encode|encoded|encodedc|encodedco|encodedcom|encodedcomm|encodedcomma|encodedcomman|encodedcommand)(?:\s+|:)`)

// DecodePowerShellEncodedCommand extracts and decodes a PowerShell UTF-16LE
// Base64 -EncodedCommand argument from cmdLine, returning the decoded UTF-8
// text (capped at MaxRawRedactInput) or an empty string if none is found or
// decoding fails.
func DecodePowerShellEncodedCommand(cmdLine string) string {
	if cmdLine == "" {
		return ""
	}
	s, _ := TruncateUTF8(cmdLine, MaxRawRedactInput)
	lower := strings.ToLower(s)

	loc := rePSEncodedFlag.FindStringSubmatchIndex(s)
	if len(loc) < 4 {
		return ""
	}
	flag := strings.ToLower(s[loc[2]:loc[3]])

	// Short -e and -ec flags appear in unrelated tools (sed, grep, cmd), so
	// require PowerShell context for 1 or 2 letter abbreviations.
	if len(flag) <= 2 && !strings.Contains(lower, "powershell") && !strings.Contains(lower, "pwsh") {
		return ""
	}

	rest := strings.TrimLeft(s[loc[1]:], " \t")
	if rest == "" {
		return ""
	}

	var b64 string
	if rest[0] == '"' || rest[0] == '\'' {
		quote := rest[0]
		end := strings.IndexByte(rest[1:], quote)
		if end < 0 {
			b64 = rest[1:]
		} else {
			b64 = rest[1 : 1+end]
		}
	} else {
		fields := strings.Fields(rest)
		if len(fields) == 0 {
			return ""
		}
		b64 = fields[0]
	}

	b64 = strings.TrimSpace(b64)
	if len(b64) < 4 {
		return ""
	}

	rawBytes, err := decodeBase64Flexible(b64)
	if err != nil || len(rawBytes) < 2 || len(rawBytes)%2 != 0 {
		return ""
	}

	u16 := make([]uint16, len(rawBytes)/2)
	for i := range u16 {
		u16[i] = binary.LittleEndian.Uint16(rawBytes[i*2 : i*2+2])
	}
	// Strip UTF-16LE BOM if present.
	if len(u16) > 0 && u16[0] == 0xFEFF {
		u16 = u16[1:]
	}

	decoded := string(utf16.Decode(u16))
	if decoded == "" || !looksLikeDecodedCommand(decoded) {
		return ""
	}

	capped, _ := TruncateUTF8(decoded, MaxRawRedactInput)
	return capped
}

func decodeBase64Flexible(s string) ([]byte, error) {
	if b, err := base64.StdEncoding.DecodeString(s); err == nil {
		return b, nil
	}
	trimmed := strings.TrimRight(s, "=")
	return base64.RawStdEncoding.DecodeString(trimmed)
}

// looksLikeDecodedCommand rejects accidental decoding of random binary blobs
// that contain null bytes or mostly non-printable control characters.
func looksLikeDecodedCommand(s string) bool {
	total := 0
	bad := 0
	for _, r := range s {
		total++
		if r == 0 || r == '\uFFFD' || (r < 0x20 && r != '\t' && r != '\n' && r != '\r') {
			bad++
		}
	}
	if total == 0 {
		return false
	}
	return bad*10 <= total
}
