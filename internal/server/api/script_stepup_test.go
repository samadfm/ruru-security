// SPDX-License-Identifier: AGPL-3.0-only
package api

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"testing"
)

func TestCanonicalScriptParamsSHA256(t *testing.T) {
	params := map[string]any{
		"b": map[string]any{"y": []any{float64(2), "z"}, "x": float64(1)},
		"a": "<&>",
	}
	sum := sha256.Sum256([]byte(`{"a":"<&>","b":{"x":1,"y":[2,"z"]}}`))
	want := hex.EncodeToString(sum[:])
	got, err := canonicalScriptParamsSHA256(params)
	if err != nil {
		t.Fatal(err)
	}
	if got != want {
		t.Fatalf("params hash = %s, want %s (console stableStringify must produce the same compact sorted JSON)", got, want)
	}
	emptySum := sha256.Sum256([]byte(`{}`))
	emptyWant := hex.EncodeToString(emptySum[:])
	for _, p := range []map[string]any{nil, {}} {
		h, err := canonicalScriptParamsSHA256(p)
		if err != nil || h != emptyWant {
			t.Fatalf("empty params hash = %s err=%v, want %s", h, err, emptyWant)
		}
	}
}

func TestBuildScriptRunStepUpTarget(t *testing.T) {
	hash := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	id1 := "11111111-1111-4111-8111-111111111111"
	id2 := "22222222-2222-4222-8222-222222222222"
	build := func(m map[string]any) (any, error) {
		raw, _ := json.Marshal(m)
		return buildScriptRunStepUpTarget(raw)
	}
	base := func() map[string]any {
		return map[string]any{
			"client_id":     " client-1 ",
			"script_id":     "script-1",
			"version":       2,
			"target_count":  2,
			"target_ids":    []string{"22222222-2222-4222-8222-222222222222", "11111111-1111-4111-8111-111111111111"},
			"params_sha256": hash,
		}
	}
	got, err := build(base())
	if err != nil {
		t.Fatalf("valid payload rejected: %v", err)
	}
	tgt, ok := got.(stepUpScriptRunV1)
	if !ok {
		t.Fatalf("unexpected type %T", got)
	}
	if tgt.ClientID != "client-1" || tgt.TargetIDs[0] != id1 || tgt.TargetIDs[1] != id2 {
		t.Fatalf("target not normalized: %+v", tgt)
	}

	bad := map[string]func(map[string]any){
		"count mismatch": func(m map[string]any) { m["target_count"] = 1 },
		"zero version":   func(m map[string]any) { m["version"] = 0 },
		"short hash":     func(m map[string]any) { m["params_sha256"] = "abc" },
		"non hex hash": func(m map[string]any) {
			m["params_sha256"] = "zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz"
		},
		"duplicate ids":  func(m map[string]any) { m["target_ids"] = []string{id1, id1}; m["target_count"] = 2 },
		"bad uuid":       func(m map[string]any) { m["target_ids"] = []string{"nope", id1} },
		"missing script": func(m map[string]any) { m["script_id"] = "" },
		"unknown field":  func(m map[string]any) { m["extra"] = true },
		"no target ids":  func(m map[string]any) { m["target_ids"] = []string{}; m["target_count"] = 0 },
	}
	for name, mutate := range bad {
		m := base()
		mutate(m)
		if _, err := build(m); err == nil {
			t.Errorf("%s: expected rejection", name)
		}
	}
}
