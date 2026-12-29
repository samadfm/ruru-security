// SPDX-License-Identifier: AGPL-3.0-only
package api

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/ruru-security/ruru/internal/signedcmd"
)

// applySignaturePolicy decides how many distinct admin signatures a new command
// needs and, for a single admin tenant, moves not_before forward by the signed
// safety delay. It must run before the envelope is canonicalised and signed,
// because the delay lives inside the signed bytes and a compromised server must
// not be able to shorten it. The admin count comes from the same pinned root list
// the agents receive, so server and agent always agree on the mode.
func (s *Server) applySignaturePolicy(ctx context.Context, env *signedcmd.Envelope, dev signedcmd.DeviceContext) (int, error) {
	roots, err := s.deps.Store.ListRootAuthenticators(ctx)
	if err != nil {
		return 0, err
	}
	if !dev.IsServerRole && env.ClientID != "" {
		for i, id := range env.Targets {
			if i >= 200 {
				break
			}
			if d, derr := s.deps.Store.GetDevice(ctx, env.ClientID, id); derr == nil && strings.Contains(strings.ToLower(d.OSName), "server") {
				dev.IsServerRole = true
				break
			}
		}
	}
	sigs, delay := signedcmd.RequiredSignaturesPolicy(*env, dev, signedcmd.TrustedAdminCount(signedcmd.TrustStore{Roots: roots}))
	if delay > 0 {
		// The delay is only a safety net if the admins are told about it, so a delayed
		// command is refused while no working email alert is set up.
		if smtp, _, serr := s.deps.Store.GetSMTPSettings(ctx); serr != nil || !smtp.Configured {
			return 0, errDelayAlertUnavailable
		}
		issued, notBefore, expires, perr := env.ParseEnvelopeTimestamps()
		if perr != nil {
			return 0, perr
		}
		window := expires.Sub(notBefore)
		env.NotBefore = issued.Add(delay).UTC().Format(time.RFC3339)
		env.ExpiresAt = issued.Add(delay + window).UTC().Format(time.RFC3339)
	}
	return sigs, nil
}

// errDelayAlertUnavailable is returned when a protected delay would apply but the email alert that makes it safe cannot be sent.
var errDelayAlertUnavailable = errors.New("email alerts are not set up")

// writePolicyError reports a signature policy failure: a missing email alert setup is a conflict the admin can fix, anything else is a server error.
func writePolicyError(w http.ResponseWriter, err error) {
	if errors.Is(err, errDelayAlertUnavailable) {
		writeError(w, http.StatusConflict, "Single admin mode runs this action after a 15 minute delay and emails the admins. Set up email in Settings first, or add a second admin.")
		return
	}
	writeError(w, http.StatusInternalServerError, "could not apply signature policy")
}
