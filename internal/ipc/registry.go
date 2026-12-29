// SPDX-License-Identifier: AGPL-3.0-only
package ipc

import (
	"bytes"
	"encoding/json"
)

// Pipe identifies which named pipe a request arrived on.
type Pipe int

// Pipes from docs/IPC.md section 1.
const (
	UserPipe Pipe = iota + 1
	AdminPipe
)

// Tier is the privilege tier of a command (ADR-006).
type Tier int

// Tiers from docs/IPC.md section 3.
const (
	Tier0 Tier = iota // read only, user pipe
	Tier1             // safe actions, user pipe
	Tier2             // privileged actions, admin pipe only
)

// Args is implemented by every command argument struct.
type Args interface {
	// Validate checks every field against its documented limits.
	Validate() *Error
}

// Command describes 1 IPC command.
type Command struct {
	Name    string
	Tier    Tier
	NewArgs func() Args
}

// allowedOn reports whether a command of this tier may be called on pipe p.
// Tier 2 is never reachable from the user pipe, and the admin pipe accepts
// Tier 2 only, so an elevated helper cannot be tricked into anything else.
func (t Tier) allowedOn(p Pipe) bool {
	switch p {
	case UserPipe:
		return t == Tier0 || t == Tier1
	case AdminPipe:
		return t == Tier2
	default:
		return false
	}
}

// Registry is the fixed command table. It is built once at start and never
// modified, so there is no way to add commands at run time.
type Registry struct {
	cmds map[string]Command
}

// NewRegistry returns the registry for docs/IPC.md v0.2.
func NewRegistry() *Registry {
	r := &Registry{cmds: make(map[string]Command)}
	for _, c := range commandTable() {
		if _, dup := r.cmds[c.Name]; dup {
			panic("ipc: duplicate command " + c.Name)
		}
		r.cmds[c.Name] = c
	}
	return r
}

// Resolve finds the command for a request on the given pipe and decodes and
// validates its arguments. A command that exists but belongs to another pipe
// returns E_UNKNOWN_CMD, exactly as if it did not exist, so the user pipe
// reveals nothing about Tier 2.
func (r *Registry) Resolve(p Pipe, req *Request) (Command, Args, *Error) {
	if req == nil {
		return Command{}, nil, badRequest("missing request")
	}
	c, ok := r.cmds[req.Cmd]
	if !ok || !c.Tier.allowedOn(p) {
		return Command{}, nil, newErr(ErrUnknownCmd, "command not available on this pipe")
	}
	args := c.NewArgs()
	raw := req.Args
	if len(raw) == 0 {
		raw = []byte("{}")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(args); err != nil {
		return Command{}, nil, badRequest("args do not match schema")
	}
	if e := args.Validate(); e != nil {
		return Command{}, nil, e
	}
	return c, args, nil
}

// Names returns every registered command name, for tests and documentation.
func (r *Registry) Names() []string {
	out := make([]string, 0, len(r.cmds))
	for n := range r.cmds {
		out = append(out, n)
	}
	return out
}

// TierOf returns the tier of a registered command.
func (r *Registry) TierOf(name string) (Tier, bool) {
	c, ok := r.cmds[name]
	return c.Tier, ok
}
