// SPDX-License-Identifier: AGPL-3.0-only
package auth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/ruru-security/ruru/internal/approval"
)

// ActionStepUpProof carries the single-use step-up challenge ID and WebAuthn
// assertion submitted inside a trust-boundary request.
type ActionStepUpProof struct {
	StepUpID  string             `json:"stepup_id"`
	Assertion approval.Assertion `json:"assertion"`
}

type canonicalStepUpEnvelope struct {
	Version int    `json:"v"`
	Action  string `json:"action"`
	Target  any    `json:"target"`
}

// MarshalCanonicalStepUpTarget serializes a versioned, server-constructed target
// struct into deterministic canonical JSON so the client cannot forge or mutate
// any field between step-up begin and execution.
func MarshalCanonicalStepUpTarget(version int, actionType string, target any) (string, error) {
	if version < 1 || strings.TrimSpace(actionType) == "" || target == nil {
		return "", ErrStepUpMismatch
	}
	b, err := json.Marshal(canonicalStepUpEnvelope{
		Version: version,
		Action:  strings.TrimSpace(actionType),
		Target:  target,
	})
	if err != nil {
		return "", fmt.Errorf("marshal canonical step-up target: %w", err)
	}
	return string(b), nil
}

// BeginActionStepUpTarget computes the canonical target hash strictly on the
// server from a versioned struct and binds the 60s single-use WebAuthn challenge
// to the immutable session UUID (Session.ID, never the rotating cookie hash).
func (s *Service) BeginActionStepUpTarget(ctx context.Context, adminID, sessionUUID, actionType string, version int, target any) (stepUpID string, challenge []byte, canonical string, err error) {
	if !isCanonicalUUID(sessionUUID) {
		return "", nil, "", errors.New("auth: step-up requires an immutable session UUID")
	}
	canon, err := MarshalCanonicalStepUpTarget(version, actionType, target)
	if err != nil {
		return "", nil, "", err
	}
	id, ch, err := s.BeginActionStepUp(ctx, adminID, sessionUUID, actionType, canon)
	if err != nil {
		return "", nil, "", err
	}
	return id, ch, canon, nil
}

// VerifyActionStepUpTarget re-computes the canonical target strictly on the
// server from the handler's versioned target struct and verifies the single-use
// WebAuthn assertion bound to the immutable session UUID.
func (s *Service) VerifyActionStepUpTarget(ctx context.Context, stepUpID, adminID, sessionUUID, actionType string, version int, target any, assertion approval.Assertion) error {
	if !isCanonicalUUID(sessionUUID) {
		return ErrStepUpMismatch
	}
	canon, err := MarshalCanonicalStepUpTarget(version, actionType, target)
	if err != nil {
		return ErrStepUpMismatch
	}
	return s.VerifyActionStepUp(ctx, stepUpID, adminID, sessionUUID, actionType, canon, assertion)
}

func isCanonicalUUID(s string) bool {
	if len(s) != 36 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if i == 8 || i == 13 || i == 18 || i == 23 {
			if c != '-' {
				return false
			}
			continue
		}
		isHex := (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
		if !isHex {
			return false
		}
	}
	return true
}
