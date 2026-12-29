// SPDX-License-Identifier: AGPL-3.0-only
package api

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"log"
	"strings"
	"time"

	"github.com/ruru-security/ruru/internal/server/mail"
)

// commandHasSignedDelay reports whether the envelope carries a safety delay, which
// is how a single admin tenant gets its extra protection on risky commands.
func commandHasSignedDelay(rec SignedCommandRecord) (runAt time.Time, ok bool) {
	issued, notBefore, _, err := rec.Envelope.ParseEnvelopeTimestamps()
	if err != nil || !notBefore.After(issued) {
		return time.Time{}, false
	}
	return notBefore, true
}

// notifyDelayedCommand audits the start of the delay and emails the admin so a
// stolen session cannot quietly run code: the mail names the action, the number
// of devices, a fingerprint of the parameters, and where to cancel. It never
// blocks the signing request and a mail failure is audited, not hidden.
func (s *Server) notifyDelayedCommand(ctx context.Context, clientID, actorID, actor, toEmail string, rec SignedCommandRecord) {
	runAt, ok := commandHasSignedDelay(rec)
	if !ok {
		return
	}
	sum := sha256.Sum256(rec.Envelope.Params)
	fingerprint := hex.EncodeToString(sum[:8])
	_ = s.deps.Store.AppendAudit(ctx, AuditEntry{
		ClientID: clientID,
		Actor:    actor,
		Action:   "command.delayed_execution_started",
		Target:   rec.CommandID,
		Details: map[string]string{
			"action":      rec.Action,
			"targets":     fmt.Sprintf("%d", len(rec.Targets)),
			"params_sha":  fingerprint,
			"runs_at_utc": runAt.UTC().Format(time.RFC3339),
		},
		At: time.Now().UTC(),
	})
	recipients := s.delayAlertRecipients(ctx, clientID, toEmail)
	if len(recipients) == 0 {
		return
	}
	smtpSettings, _, err := s.deps.Store.GetSMTPSettings(ctx)
	if err != nil || !smtpSettings.Configured {
		_ = s.deps.Store.AppendAudit(ctx, AuditEntry{ClientID: clientID, Actor: actor, Action: "command.delay_alert_not_sent", Target: rec.CommandID, Details: map[string]string{"reason": "mail not configured"}, At: time.Now().UTC()})
		return
	}
	password, err := s.deps.Store.GetSMTPPassword(ctx)
	if err != nil {
		log.Printf("delay alert: could not read mail password: %v", err)
		_ = s.deps.Store.AppendAudit(ctx, AuditEntry{ClientID: clientID, Actor: actor, Action: "command.delay_alert_failed", Target: rec.CommandID, Details: map[string]string{"reason": "mail password unavailable"}, At: time.Now().UTC()})
		return
	}
	origin := s.deps.CanonicalOrigin
	body := fmt.Sprintf("A command was signed and will run in a protected delay window.\n\nAction: %s\nDevices: %d\nParameter fingerprint: %s\nRuns at (UTC): %s\n\nIf you did not do this, open the console at %s, open the device page and cancel the command under Pending command approvals before it runs.\n\nCommand id: %s\n",
		rec.Action, len(rec.Targets), fingerprint, runAt.UTC().Format(time.RFC3339), origin, rec.CommandID)
	go func() {
		sendCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 45*time.Second)
		defer cancel()
		err := mail.Send(sendCtx, mail.SMTPConfig{
			Host:        smtpSettings.Host,
			Port:        smtpSettings.Port,
			TLSMode:     smtpSettings.TLSMode,
			Username:    smtpSettings.Username,
			Password:    password,
			FromName:    smtpSettings.FromName,
			FromAddress: smtpSettings.FromAddress,
		}, mail.Message{To: recipients[0], Subject: "Ruru: a command will run soon, cancel it if this was not you", Text: body})
		for _, extra := range recipients[1:] {
			if e2 := mail.Send(sendCtx, mail.SMTPConfig{
				Host: smtpSettings.Host, Port: smtpSettings.Port, TLSMode: smtpSettings.TLSMode, Username: smtpSettings.Username,
				Password: password, FromName: smtpSettings.FromName, FromAddress: smtpSettings.FromAddress,
			}, mail.Message{To: extra, Subject: "Ruru: a command will run soon, cancel it if this was not you", Text: body}); e2 != nil && err == nil {
				err = e2
			}
		}
		if err != nil {
			log.Printf("delay alert mail failed: %v", err)
			_ = s.deps.Store.AppendAudit(sendCtx, AuditEntry{ClientID: clientID, Actor: actor, Action: "command.delay_alert_failed", Target: rec.CommandID, At: time.Now().UTC()})
		}
	}()
}

// delayAlertRecipients lists the signing admin plus every active installation Owner
// and MSP Admin the signer is allowed to see, without duplicates, so a stolen session
// cannot hide the alert from the people who can cancel the command.
func (s *Server) delayAlertRecipients(ctx context.Context, clientID, actorEmail string) []string {
	seen := map[string]bool{}
	var out []string
	add := func(e string) {
		e = strings.TrimSpace(e)
		k := strings.ToLower(e)
		if e == "" || seen[k] {
			return
		}
		seen[k] = true
		out = append(out, e)
	}
	add(actorEmail)
	if s.deps.Auth != nil {
		if emails, err := s.deps.Auth.AlertRecipientEmails(ctx, clientID); err == nil {
			for _, e := range emails {
				add(e)
			}
		}
	}
	return out
}

// delayedSigningWindow is how long after creation a command with a protected delay can still be signed.
// The delay starts at creation, so a late signature would leave the admins less warning than promised.
const delayedSigningWindow = 5 * time.Minute

// delayedSigningWindowClosed reports whether a delayed command is too old to be signed.
func delayedSigningWindowClosed(rec SignedCommandRecord, now time.Time) bool {
	issued, notBefore, _, err := rec.Envelope.ParseEnvelopeTimestamps()
	if err != nil || !notBefore.After(issued) {
		return false
	}
	return now.After(issued.Add(delayedSigningWindow))
}
