// SPDX-License-Identifier: AGPL-3.0-only
package agentapi

import (
	"bytes"
	"encoding/json"
	"reflect"
	"testing"

	"github.com/ruru-security/ruru/internal/agent/inventory"
	agentreport "github.com/ruru-security/ruru/internal/agent/report"
)

// fill sets every field reachable from v to a non zero value, adding 1 element
// to every slice and map, so that json omitempty never hides a field.
func fill(v reflect.Value, depth int) {
	if depth > 8 {
		return
	}
	switch v.Kind() {
	case reflect.Pointer:
		if v.IsNil() {
			v.Set(reflect.New(v.Type().Elem()))
		}
		fill(v.Elem(), depth+1)
	case reflect.Struct:
		for i := 0; i < v.NumField(); i++ {
			if v.Type().Field(i).IsExported() {
				fill(v.Field(i), depth+1)
			}
		}
	case reflect.Slice:
		s := reflect.MakeSlice(v.Type(), 1, 1)
		fill(s.Index(0), depth+1)
		v.Set(s)
	case reflect.Map:
		m := reflect.MakeMap(v.Type())
		k := reflect.New(v.Type().Key()).Elem()
		fill(k, depth+1)
		e := reflect.New(v.Type().Elem()).Elem()
		fill(e, depth+1)
		m.SetMapIndex(k, e)
		v.Set(m)
	case reflect.String:
		v.SetString("x")
	case reflect.Bool:
		v.SetBool(true)
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		v.SetInt(1)
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		v.SetUint(1)
	case reflect.Float32, reflect.Float64:
		v.SetFloat(1)
	}
}

// TestAgentReportDecodesOnServer is the agent to server contract: every field
// the agent can send must be accepted by the server's strict decoder. A Linux
// agent sending a field the server did not know took a device offline on
// 2026-12-06 (every report answered 400).
func TestAgentReportDecodesOnServer(t *testing.T) {
	var r agentreport.Report
	fill(reflect.ValueOf(&r).Elem(), 0)
	body, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	var got Report
	if err := dec.Decode(&got); err != nil {
		t.Fatalf("server rejects a field the agent sends: %v", err)
	}
}

// TestAgentSoftwareCapWithinServerLimit keeps the agent inventory cap inside
// the server limit, otherwise large hosts are refused on every report.
func TestAgentSoftwareCapWithinServerLimit(t *testing.T) {
	if inventory.MaxSoftwareItems > MaxSoftware {
		t.Fatalf("agent MaxSoftwareItems %d exceeds server MaxSoftware %d", inventory.MaxSoftwareItems, MaxSoftware)
	}
}
