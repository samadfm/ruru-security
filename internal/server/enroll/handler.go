// SPDX-License-Identifier: AGPL-3.0-only

package enroll

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"unicode"
)

// MaxRequestBytes bounds the enrollment request body.
const MaxRequestBytes = 16 << 10

// Limiter is implemented by the gateway's per source address rate limiter.
type Limiter interface {
	Allow(r *http.Request) bool
}

// Handler serves POST /agent/v1/enroll on the agent port (8443). It is the
// only agent endpoint that does not need a client certificate.
func (e *Enroller) Handler(lim Limiter) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Type", "application/json")
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			http.Error(w, `{"error":"method"}`, http.StatusMethodNotAllowed)
			return
		}
		if lim != nil && !lim.Allow(r) {
			http.Error(w, `{"error":"slow down"}`, http.StatusTooManyRequests)
			return
		}
		if ct := r.Header.Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
			http.Error(w, `{"error":"content type"}`, http.StatusUnsupportedMediaType)
			return
		}
		body, err := io.ReadAll(io.LimitReader(r.Body, MaxRequestBytes+1))
		if err != nil || len(body) > MaxRequestBytes {
			http.Error(w, `{"error":"too large"}`, http.StatusRequestEntityTooLarge)
			return
		}
		var req Request
		dec := json.NewDecoder(bytes.NewReader(body))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&req); err != nil || dec.More() {
			http.Error(w, `{"error":"bad request"}`, http.StatusBadRequest)
			return
		}
		req.Hostname = cleanHostname(req.Hostname)
		res, err := e.Enroll(r.Context(), req)
		if err != nil {
			// Same answer for every refusal; details only in the server log.
			code := http.StatusForbidden
			msg := `{"error":"enrollment refused"}`
			switch {
			case errors.Is(err, ErrPendingCapReached):
				code = http.StatusTooManyRequests
				msg = `{"error":"pending device cap reached"}`
			case errors.Is(err, ErrInternal):
				code = http.StatusInternalServerError
			}
			http.Error(w, msg, code)
			return
		}
		_ = json.NewEncoder(w).Encode(res)
	})
}

// cleanHostname keeps a display name safe: letters, digits, dot, dash and
// underscore only, at most 63 characters.
func cleanHostname(s string) string {
	var b strings.Builder
	for _, r := range s {
		if b.Len() >= 63 {
			break
		}
		if r < 128 && (unicode.IsLetter(r) || unicode.IsDigit(r) || r == '.' || r == '-' || r == '_') {
			b.WriteRune(r)
		}
	}
	return b.String()
}
