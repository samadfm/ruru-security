// SPDX-License-Identifier: AGPL-3.0-only
package ipc

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"regexp"
	"unicode/utf8"
)

// Protocol limits from docs/IPC.md section 2.
const (
	ProtocolVersion = 1
	MaxMessageSize  = 1 << 20 // 1 MiB
	MaxDepth        = 8
	MaxKeyLen       = 64
	MaxKeysPerObj   = 256
	MaxTokens       = 8192
)

var (
	reKey = regexp.MustCompile(`^[a-z][a-z0-9_]*$`)
	reCmd = regexp.MustCompile(`^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*){1,3}$`)
)

// Request is the decoded request envelope.
type Request struct {
	V    int             `json:"v"`
	ID   string          `json:"id"`
	Cmd  string          `json:"cmd"`
	Args json.RawMessage `json:"args,omitempty"`
}

// Response is the reply envelope.
type Response struct {
	V      int             `json:"v"`
	ID     string          `json:"id"`
	OK     bool            `json:"ok"`
	Result json.RawMessage `json:"result,omitempty"`
	Error  *Error          `json:"error,omitempty"`
}

// DecodeRequest parses and validates a raw pipe message.
//
// It enforces, before any struct decoding:
//   - size at most MaxMessageSize, valid UTF-8
//   - exactly 1 JSON object with no trailing data
//   - nesting depth at most MaxDepth
//   - every object key is lower case snake case ASCII (this also defeats
//     encoding/json case insensitive field matching tricks such as "CMD"
//     or the Kelvin sign) and no key repeats within an object
//
// It then decodes strictly (unknown fields rejected) and checks the
// envelope fields. Command arguments are validated later by the registry.
func DecodeRequest(msg []byte) (*Request, *Error) {
	if len(msg) > MaxMessageSize {
		return nil, newErr(ErrTooLarge, "message exceeds 1 MiB")
	}
	if len(msg) == 0 {
		return nil, badRequest("empty message")
	}
	if !utf8.Valid(msg) {
		return nil, badRequest("message is not valid UTF-8")
	}
	if e := checkStructure(msg); e != nil {
		return nil, e
	}

	var req Request
	dec := json.NewDecoder(bytes.NewReader(msg))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		return nil, badRequest("envelope does not match schema")
	}

	if req.V != ProtocolVersion {
		return nil, badRequest("unsupported protocol version")
	}
	if !IsUUID(req.ID) {
		return nil, badRequest("id must be a canonical UUID")
	}
	if !reCmd.MatchString(req.Cmd) {
		return nil, badRequest("cmd is malformed")
	}
	if len(req.Args) > 0 {
		trimmed := bytes.TrimSpace(req.Args)
		if bytes.Equal(trimmed, []byte("null")) {
			req.Args = nil
		} else if len(trimmed) == 0 || trimmed[0] != '{' {
			return nil, badRequest("args must be an object")
		}
	}
	return &req, nil
}

// frame tracks 1 open object or array while walking tokens.
type frame struct {
	isObject  bool
	expectKey bool
	keys      map[string]struct{}
}

// afterValue marks that the enclosing object, if any, now expects a key.
func afterValue(stack []*frame) {
	if len(stack) > 0 && stack[len(stack)-1].isObject {
		stack[len(stack)-1].expectKey = true
	}
}

// checkStructure walks the token stream once to enforce structural rules
// that encoding/json does not enforce itself.
func checkStructure(msg []byte) *Error {
	dec := json.NewDecoder(bytes.NewReader(msg))
	dec.UseNumber()

	var stack []*frame
	values := 0
	tokens := 0

	for {
		tok, err := dec.Token()
		tokens++
		if tokens > MaxTokens {
			return badRequest("too many JSON tokens")
		}
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return badRequest("invalid JSON")
		}

		var top *frame
		if len(stack) > 0 {
			top = stack[len(stack)-1]
		}

		// Object key position.
		if top != nil && top.isObject && top.expectKey {
			if d, ok := tok.(json.Delim); ok && d == '}' {
				stack = stack[:len(stack)-1]
				afterValue(stack)
				continue
			}
			key, ok := tok.(string)
			if !ok {
				return badRequest("invalid JSON")
			}
			if len(key) > MaxKeyLen || !reKey.MatchString(key) {
				return badRequest("object keys must be lower case snake case")
			}
			if _, dup := top.keys[key]; dup {
				return badRequest("duplicate key")
			}
			if len(top.keys) >= MaxKeysPerObj {
				return badRequest("too many keys in object")
			}
			top.keys[key] = struct{}{}
			top.expectKey = false
			continue
		}

		// Value position.
		if len(stack) == 0 {
			values++
			if values > 1 {
				return badRequest("trailing data after JSON object")
			}
			if d, ok := tok.(json.Delim); !ok || d != '{' {
				return badRequest("message must be a JSON object")
			}
		}

		switch d := tok.(type) {
		case json.Delim:
			switch d {
			case '{', '[':
				if len(stack)+1 > MaxDepth {
					return badRequest("nesting too deep")
				}
				f := &frame{isObject: d == '{', expectKey: d == '{'}
				if f.isObject {
					f.keys = make(map[string]struct{})
				}
				stack = append(stack, f)
			case ']':
				stack = stack[:len(stack)-1]
				afterValue(stack)
			default:
				return badRequest("invalid JSON")
			}
		default:
			afterValue(stack)
		}
	}

	if values != 1 || len(stack) != 0 {
		return badRequest("invalid JSON")
	}
	return nil
}
