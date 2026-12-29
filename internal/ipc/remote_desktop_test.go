// SPDX-License-Identifier: AGPL-3.0-only
package ipc

import (
	"encoding/json"
	"testing"
)

type fakeRemoteActions struct {
	accepted     string
	denied       string
	disconnected int
}

func (f *fakeRemoteActions) AcceptRemoteConsent(sessionID string) (RemoteActionAck, *Error) {
	f.accepted = sessionID
	return RemoteActionAck{OK: true, Message: "accepted"}, nil
}

func (f *fakeRemoteActions) DenyRemoteConsent(sessionID string) (RemoteActionAck, *Error) {
	f.denied = sessionID
	return RemoteActionAck{OK: true, Message: "denied"}, nil
}

func (f *fakeRemoteActions) DisconnectRemoteSession() (RemoteActionAck, *Error) {
	f.disconnected++
	return RemoteActionAck{OK: true, Message: "disconnected"}, nil
}

func TestTier0DispatcherRemoteDesktopActions(t *testing.T) {
	t.Parallel()
	fake := &fakeRemoteActions{}
	disp := &Tier0Dispatcher{
		Registry:             NewRegistry(),
		RemoteDesktopActions: fake,
	}

	// Invalid UUID rejected for remote.consent_accept.
	badReq, _ := json.Marshal(Request{
		V:    ProtocolVersion,
		ID:   NewRequestID(),
		Cmd:  "remote.consent_accept",
		Args: json.RawMessage(`{"session_id":"not-a-uuid"}`),
	})
	if resp := disp.Handle(badReq); resp.OK {
		t.Fatal("expected invalid session_id to be rejected")
	}

	sid := "11111111-1111-4111-8111-111111111111"
	accReq, _ := json.Marshal(Request{
		V:    ProtocolVersion,
		ID:   NewRequestID(),
		Cmd:  "remote.consent_accept",
		Args: json.RawMessage(`{"session_id":"` + sid + `"}`),
	})
	if resp := disp.Handle(accReq); !resp.OK || fake.accepted != sid {
		t.Fatalf("remote.consent_accept failed: resp=%+v accepted=%q", resp, fake.accepted)
	}

	denyReq, _ := json.Marshal(Request{
		V:    ProtocolVersion,
		ID:   NewRequestID(),
		Cmd:  "remote.consent_deny",
		Args: json.RawMessage(`{"session_id":"` + sid + `"}`),
	})
	if resp := disp.Handle(denyReq); !resp.OK || fake.denied != sid {
		t.Fatalf("remote.consent_deny failed: resp=%+v denied=%q", resp, fake.denied)
	}

	discReq, _ := json.Marshal(Request{
		V:    ProtocolVersion,
		ID:   NewRequestID(),
		Cmd:  "remote.disconnect",
		Args: json.RawMessage(`{}`),
	})
	if resp := disp.Handle(discReq); !resp.OK || fake.disconnected != 1 {
		t.Fatalf("remote.disconnect failed: resp=%+v disconnected=%d", resp, fake.disconnected)
	}
}
