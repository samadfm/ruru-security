// SPDX-License-Identifier: AGPL-3.0-only
package api

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"

	"github.com/ruru-security/ruru/internal/server/auth"
)

// stepUpScriptRunV1 is the versioned canonical step-up target for script.run.
// It binds the script, version, exact sorted target device ids and a hash of the
// script parameters, so none of them can be swapped after the admin approves.
type stepUpScriptRunV1 struct {
	ClientID     string   `json:"client_id"`
	ScriptID     string   `json:"script_id"`
	Version      int      `json:"version"`
	TargetCount  int      `json:"target_count"`
	TargetIDs    []string `json:"target_ids"`
	ParamsSHA256 string   `json:"params_sha256"`
}

// canonicalScriptParamsSHA256 hashes the params as compact JSON with sorted keys
// and no HTML escaping. The console computes the same hash with a stable stringify.
func canonicalScriptParamsSHA256(params map[string]any) (string, error) {
	if params == nil {
		params = map[string]any{}
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(params); err != nil {
		return "", err
	}
	sum := sha256.Sum256(bytes.TrimRight(buf.Bytes(), "\n"))
	return hex.EncodeToString(sum[:]), nil
}

func buildScriptRunStepUpTarget(rawPayload json.RawMessage) (any, error) {
	var p stepUpScriptRunV1
	if err := decodeStrictRaw(rawPayload, &p); err != nil {
		return nil, auth.ErrStepUpMismatch
	}
	cid := strings.TrimSpace(p.ClientID)
	sid := strings.TrimSpace(p.ScriptID)
	sha := strings.ToLower(strings.TrimSpace(p.ParamsSHA256))
	if cid == "" || sid == "" || p.Version < 1 || p.TargetCount < 1 || len(sha) != 64 {
		return nil, auth.ErrStepUpMismatch
	}
	for _, c := range sha {
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return nil, auth.ErrStepUpMismatch
		}
	}
	targetIDs, err := normalizeStepUpTargets(p.TargetIDs)
	if err != nil || len(targetIDs) != p.TargetCount {
		return nil, auth.ErrStepUpMismatch
	}
	return stepUpScriptRunV1{
		ClientID:     cid,
		ScriptID:     sid,
		Version:      p.Version,
		TargetCount:  p.TargetCount,
		TargetIDs:    targetIDs,
		ParamsSHA256: sha,
	}, nil
}
