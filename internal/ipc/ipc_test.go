// SPDX-License-Identifier: AGPL-3.0-only
package ipc

import (
	"strconv"
	"strings"
	"testing"
)

const testID = "0193a2c4-7f10-7c3a-9d2e-5b1f0a6c8e11"

func req(cmd, args string) string {
	s := `{"v":1,"id":"` + testID + `","cmd":"` + cmd + `"`
	if args != "" {
		s += `,"args":` + args
	}
	return s + "}"
}

func wantCode(t *testing.T, name string, e *Error, code Code) {
	t.Helper()
	if e == nil {
		t.Fatalf("%s: want %s, got success", name, code)
	}
	if e.Code != code {
		t.Fatalf("%s: want %s, got %s (%s)", name, code, e.Code, e.Message)
	}
}

func TestDecodeValid(t *testing.T) {
	r, e := DecodeRequest([]byte(req("alerts.list", `{"status":"new","limit":50}`)))
	if e != nil {
		t.Fatalf("unexpected error: %v", e)
	}
	if r.Cmd != "alerts.list" || r.ID != testID {
		t.Fatalf("bad decode: %+v", r)
	}
}

func TestDecodeRejects(t *testing.T) {
	cases := map[string]string{
		"empty":                 ``,
		"not object":            `[1,2,3]`,
		"string":                `"hello"`,
		"trailing object":       req("system.status", "") + `{}`,
		"trailing garbage":      req("system.status", "") + ` x`,
		"duplicate key":         `{"v":1,"v":1,"id":"` + testID + `","cmd":"system.status"}`,
		"duplicate escaped key": `{"v":1,"id":"` + testID + `","cmd":"system.status","\u0063md":"guard.isolate_disable"}`,
		"upper case key":        `{"v":1,"id":"` + testID + `","CMD":"system.status"}`,
		"kelvin sign key":       `{"v":1,"id":"` + testID + `","cmd":"system.status","\u212aey":1}`,
		"duplicate nested":      req("alerts.list", `{"limit":1,"limit":2}`),
		"unknown field":         `{"v":1,"id":"` + testID + `","cmd":"system.status","extra":true}`,
		"bad version":           `{"v":2,"id":"` + testID + `","cmd":"system.status"}`,
		"bad id":                `{"v":1,"id":"not-a-uuid","cmd":"system.status"}`,
		"upper case uuid":       `{"v":1,"id":"0193A2C4-7F10-7C3A-9D2E-5B1F0A6C8E11","cmd":"system.status"}`,
		"bad cmd":               req("System.Status", ""),
		"cmd injection":         req("system.status;rm", ""),
		"args array":            req("alerts.list", `[1]`),
		"args string":           req("alerts.list", `"x"`),
		"invalid utf8":          "{\"v\":1,\"id\":\"" + testID + "\",\"cmd\":\"system.status\",\"args\":{\"x\":\"\xff\"}}",
		"truncated":             `{"v":1,"id":"`,
	}
	for name, msg := range cases {
		if _, e := DecodeRequest([]byte(msg)); e == nil {
			t.Errorf("%s: expected rejection", name)
		}
	}
}

func TestDecodeDepth(t *testing.T) {
	ok := req("alerts.list", `{"a":{"b":{"c":{"d":{"e":{"f":1}}}}}}`) // depth 7
	if _, e := DecodeRequest([]byte(ok)); e != nil && e.Message == "nesting too deep" {
		t.Fatalf("depth 7 should pass structure check")
	}
	deep := req("alerts.list", `{"a":{"b":{"c":{"d":{"e":{"f":{"g":{"h":1}}}}}}}}`) // depth 9
	_, e := DecodeRequest([]byte(deep))
	if e == nil || e.Message != "nesting too deep" {
		t.Fatalf("depth 9 must be rejected, got %v", e)
	}
}

func TestDecodeTooLarge(t *testing.T) {
	big := req("alerts.list", `{"cursor":"`+strings.Repeat("a", MaxMessageSize)+`"}`)
	_, e := DecodeRequest([]byte(big))
	wantCode(t, "too large", e, ErrTooLarge)
}

func TestTierIsolation(t *testing.T) {
	reg := NewRegistry()
	for _, name := range reg.Names() {
		tier, _ := reg.TierOf(name)
		args := `{}`
		r := &Request{V: 1, ID: testID, Cmd: name, Args: []byte(args)}
		_, _, eUser := reg.Resolve(UserPipe, r)
		_, _, eAdmin := reg.Resolve(AdminPipe, r)
		switch tier {
		case Tier2:
			wantCode(t, name+" on user pipe", eUser, ErrUnknownCmd)
		case Tier0, Tier1:
			if eAdmin == nil || eAdmin.Code != ErrUnknownCmd {
				t.Errorf("%s: tier %d must not be callable on admin pipe", name, tier)
			}
		}
	}
}

func TestUnknownCommand(t *testing.T) {
	reg := NewRegistry()
	for _, name := range []string{"defender.disable", "defender.add_exclusion", "ruru.stop", "audit.delete", "system.exec"} {
		r := &Request{V: 1, ID: testID, Cmd: name}
		for _, p := range []Pipe{UserPipe, AdminPipe} {
			_, _, e := reg.Resolve(p, r)
			wantCode(t, name, e, ErrUnknownCmd)
		}
	}
}

func resolve(t *testing.T, p Pipe, cmd, args string) *Error {
	t.Helper()
	r, e := DecodeRequest([]byte(req(cmd, args)))
	if e != nil {
		return e
	}
	_, _, e = NewRegistry().Resolve(p, r)
	return e
}

func TestArgsValidation(t *testing.T) {
	type tc struct {
		pipe Pipe
		cmd  string
		args string
		ok   bool
	}
	guid := `"` + testID + `"`
	hash := `"` + strings.Repeat("a", 64) + `"`
	cases := []tc{
		{UserPipe, "system.status", "", true},
		{UserPipe, "system.status", `{}`, true},
		{UserPipe, "system.status", `{"x":1}`, false},
		{UserPipe, "alerts.list", `{"limit":500}`, true},
		{UserPipe, "alerts.list", `{"limit":501}`, false},
		{UserPipe, "alerts.list", `{"limit":-1}`, false},
		{UserPipe, "alerts.list", `{"status":"hidden"}`, false},
		{UserPipe, "alerts.list", `{"cursor":"../../etc"}`, false},
		{UserPipe, "alerts.get", `{"alert_id":` + guid + `}`, true},
		{UserPipe, "alerts.get", `{"alert_id":"x"}`, false},
		{UserPipe, "events.query", `{"category":"process","from":"2026-12-01T00:00:00Z","to":"2026-12-01T12:00:00Z","limit":100}`, true},
		{UserPipe, "events.query", `{"category":"process","from":"2026-12-01T00:00:00Z","to":"2026-12-03T00:00:00Z","limit":100}`, false},
		{UserPipe, "events.query", `{"category":"process","from":"2026-12-02T00:00:00Z","to":"2026-12-01T00:00:00Z","limit":100}`, false},
		{UserPipe, "events.query", `{"category":"secrets","from":"2026-12-01T00:00:00Z","to":"2026-12-01T01:00:00Z","limit":1}`, false},
		{UserPipe, "posture.list", `{"group":"network"}`, true},
		{UserPipe, "posture.list", `{"group":"x"}`, false},
		{AdminPipe, "guard.process_kill", `{"pid":8124,"process_guid":` + guid + `}`, true},
		{AdminPipe, "guard.process_kill", `{"pid":4,"process_guid":` + guid + `}`, false},
		{AdminPipe, "guard.process_kill", `{"pid":0,"process_guid":` + guid + `}`, false},
		{AdminPipe, "guard.process_kill", `{"pid":-1,"process_guid":` + guid + `}`, false},
		{AdminPipe, "guard.process_kill", `{"pid":99999999999,"process_guid":` + guid + `}`, false},
		{AdminPipe, "guard.process_kill", `{"pid":"8124","process_guid":` + guid + `}`, false},
		{AdminPipe, "guard.file_quarantine", `{"path":"C:\\Users\\sam\\Downloads\\bad.exe","sha256":` + hash + `}`, true},
		{AdminPipe, "guard.file_quarantine", `{"path":"C:\\Users\\sam\\Downloads\\bad.exe","sha256":"ABC"}`, false},
		{AdminPipe, "guard.firewall_block_ip", `{"remote_ip":"203.0.113.7","direction":"outbound","expires_hours":24}`, true},
		{AdminPipe, "guard.firewall_block_ip", `{"remote_ip":"2001:db8::1","direction":"both","expires_hours":0}`, true},
		{AdminPipe, "guard.firewall_block_ip", `{"remote_ip":"127.0.0.1","direction":"outbound","expires_hours":1}`, false},
		{AdminPipe, "guard.firewall_block_ip", `{"remote_ip":"0.0.0.0","direction":"outbound","expires_hours":1}`, false},
		{AdminPipe, "guard.firewall_block_ip", `{"remote_ip":"::ffff:127.0.0.1","direction":"outbound","expires_hours":1}`, false},
		{AdminPipe, "guard.firewall_block_ip", `{"remote_ip":"::ffff:0.0.0.0","direction":"outbound","expires_hours":1}`, false},
		{AdminPipe, "guard.firewall_block_ip", `{"remote_ip":"::1","direction":"outbound","expires_hours":1}`, false},
		{AdminPipe, "guard.firewall_block_ip", `{"remote_ip":"224.0.0.1","direction":"outbound","expires_hours":1}`, false},
		{AdminPipe, "guard.firewall_block_ip", `{"remote_ip":"255.255.255.255","direction":"outbound","expires_hours":1}`, false},
		{AdminPipe, "guard.firewall_block_ip", `{"remote_ip":"::ffff:203.0.113.7","direction":"outbound","expires_hours":1}`, true},
		{AdminPipe, "guard.firewall_block_ip", `{"remote_ip":"fe80::1%eth0","direction":"outbound","expires_hours":1}`, false},
		{AdminPipe, "guard.firewall_block_ip", `{"remote_ip":"203.0.113.7","direction":"sideways","expires_hours":1}`, false},
		{AdminPipe, "guard.firewall_block_ip", `{"remote_ip":"203.0.113.7","direction":"outbound","expires_hours":721}`, false},
		{AdminPipe, "guard.firewall_unblock", `{"rule_id":"Ruru:` + testID + `"}`, true},
		{AdminPipe, "guard.firewall_unblock", `{"rule_id":"Core Networking - DNS"}`, false},
		{AdminPipe, "guard.isolate_enable", `{"confirm":true}`, true},
		{AdminPipe, "guard.isolate_enable", `{"confirm":false}`, false},
		{AdminPipe, "guard.isolate_enable", `{}`, false},
		{AdminPipe, "defender.harden", `{"setting":"real_time_protection_on"}`, true},
		{AdminPipe, "defender.harden", `{"setting":"real_time_protection_off"}`, false},
		{AdminPipe, "defender.harden", `{"setting":"exclusion_add"}`, false},
		{AdminPipe, "posture.fix_apply", `{"check_id":"RURU-POS-0004"}`, true},
		{AdminPipe, "posture.fix_apply", `{"check_id":"RURU-POS-4"}`, false},
		{AdminPipe, "alerts.resolve", `{"alert_id":` + guid + `,"note":"checked"}`, true},
		{AdminPipe, "alerts.resolve", `{"alert_id":` + guid + `,"note":"bad\u0007bell"}`, false},
		{AdminPipe, "alerts.resolve", `{"alert_id":` + guid + `,"note":"safe\u202Eexe.txt"}`, false},
		{AdminPipe, "alerts.mark_false_positive", `{"alert_id":` + guid + `,"reason":""}`, false},
		{AdminPipe, "settings.set", `{"ui_mode":"expert"}`, true},
		{AdminPipe, "settings.set", `{}`, false},
		{AdminPipe, "settings.set", `{"auto_response_rules":["RURU-PROC-0001"]}`, true},
		{AdminPipe, "settings.set", `{"auto_response_rules":["RURU-PROC-0001","RURU-PROC-0001"]}`, false},
		{AdminPipe, "settings.set", `{"auto_response_rules":["anything"]}`, false},
	}
	for _, c := range cases {
		e := resolve(t, c.pipe, c.cmd, c.args)
		if c.ok && e != nil {
			t.Errorf("%s %s: want ok, got %v", c.cmd, c.args, e)
		}
		if !c.ok && e == nil {
			t.Errorf("%s %s: want rejection, got ok", c.cmd, c.args)
		}
	}
}

func TestPathSyntax(t *testing.T) {
	good := []string{
		`C:\Users\sam\Downloads\invoice.exe`,
		`d:\data\file.txt`,
		`C:\Users\sam\Ngā tūhono\file.txt`,
	}
	bad := []string{
		``,
		`invoice.exe`,
		`\Users\sam\file.txt`,
		`\\?\C:\Windows\file.txt`,
		`\\.\PhysicalDrive0`,
		`\\server\share\file.txt`,
		`//?/C:/Windows/file.txt`,
		`C:/Users/sam/file.txt`,
		`C:\Users\sam\..\..\Windows\System32\lsass.exe`,
		`C:\Users\sam\.\file.txt`,
		`C:\Users\sam\file.txt:hidden`,
		`C:\Users\sam\file.txt::$DATA`,
		`C:\Windows\System32\lsass.exe.`,
		`C:\Windows\System32\lsass.exe `,
		`C:\Users\sam \file.txt`,
		`C:\Users\sam\CON`,
		`C:\Users\sam\nul.txt`,
		`C:\Users\sam\COM1.log`,
		`C:\Users\sam\lpt9`,
		"C:\\Users\\sam\\COM\u00b9",
		`C:\Users\sam\a|b`,
		`C:\Users\sam\a*`,
		"C:\\Users\\sam\\a\tb",
		`C:\Users\\sam\file.txt`,
		`C:\`,
		`C:\` + strings.Repeat("a", MaxPathLen),
	}
	for _, p := range good {
		if !ValidatePathSyntax(p) {
			t.Errorf("want accepted: %q", p)
		}
	}
	for _, p := range bad {
		if ValidatePathSyntax(p) {
			t.Errorf("want rejected: %q", p)
		}
	}
}

func FuzzDecodeRequest(f *testing.F) {
	seeds := []string{
		req("system.status", ""),
		req("alerts.list", `{"status":"new","limit":50}`),
		req("guard.process_kill", `{"pid":8124,"process_guid":"`+testID+`"}`),
		`{"v":1,"v":1}`,
		`{"a":{"b":{"c":{"d":{"e":{"f":{"g":{"h":1}}}}}}}}`,
		req("system.status", "") + "{}",
		`{"\u212aey":1}`,
		`[]`, `null`, `""`, `{`,
	}
	for _, s := range seeds {
		f.Add([]byte(s))
	}
	reg := NewRegistry()
	f.Fuzz(func(t *testing.T, data []byte) {
		r, e := DecodeRequest(data)
		if e != nil {
			if r != nil {
				t.Fatal("request returned together with error")
			}
			return
		}
		for _, p := range []Pipe{UserPipe, AdminPipe} {
			c, args, e := reg.Resolve(p, r)
			if e == nil {
				if args == nil {
					t.Fatal("nil args on success")
				}
				if !c.Tier.allowedOn(p) {
					t.Fatalf("tier %d resolved on pipe %d", c.Tier, p)
				}
			}
		}
	})
}

func FuzzValidateArgs(f *testing.F) {
	for _, seed := range []string{
		`{}`,
		`{"status":"new","limit":50}`,
		`{"path":"C:\\Users\\sam\\Downloads\\bad.exe","sha256":"` + strings.Repeat("a", 64) + `"}`,
		`null`, `[]`, `"text"`, `{`,
	} {
		f.Add([]byte(seed))
	}
	reg := NewRegistry()
	commands := commandTable()
	f.Fuzz(func(t *testing.T, data []byte) {
		for _, command := range commands {
			pipe := UserPipe
			if command.Tier == Tier2 {
				pipe = AdminPipe
			}
			_, _, _ = reg.Resolve(pipe, &Request{V: ProtocolVersion, ID: testID, Cmd: command.Name, Args: data})
		}
	})
}

func TestNilRequest(t *testing.T) {
	_, _, e := NewRegistry().Resolve(UserPipe, nil)
	wantCode(t, "nil request", e, ErrBadRequest)
}

func TestKeyAndTokenCaps(t *testing.T) {
	var b strings.Builder
	b.WriteString(`{"a":{`)
	for i := 0; i < MaxKeysPerObj+1; i++ {
		if i > 0 {
			b.WriteString(",")
		}
		b.WriteString(`"k` + strconv.Itoa(i) + `":1`)
	}
	b.WriteString(`}}`)
	if _, e := DecodeRequest([]byte(b.String())); e == nil || e.Message != "too many keys in object" {
		t.Fatalf("want key cap rejection, got %v", e)
	}
	arr := `{"a":[` + strings.Repeat("1,", MaxTokens) + `1]}`
	if _, e := DecodeRequest([]byte(arr)); e == nil || e.Message != "too many JSON tokens" {
		t.Fatalf("want token cap rejection, got %v", e)
	}
}

func TestPathAllowsRLONames(t *testing.T) {
	// Malware often hides its extension with U+202E; quarantine must still
	// accept such names.
	if !ValidatePathSyntax("C:\\Users\\sam\\Downloads\\invoice\u202Efdp.exe") {
		t.Fatal("RLO file names must remain quarantinable")
	}
}
