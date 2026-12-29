// SPDX-License-Identifier: AGPL-3.0-only
package ipc

import (
	"encoding/json"
	"testing"
)

type fakeOwnerKeyActions struct {
	gotReqID string
	ack      OwnerKeyAck
	err      *Error
}

func (f *fakeOwnerKeyActions) ApproveOwnerKey(requestID string) (OwnerKeyAck, *Error) {
	f.gotReqID = requestID
	return f.ack, f.err
}

func TestOwnerKeyApproveIPCDispatchAndValidation(t *testing.T) {
	const validUUID = "11111111-1111-4111-8111-111111111111"

	fake := &fakeOwnerKeyActions{
		ack: OwnerKeyAck{Approved: true, Message: "Owner key approved."},
	}
	disp := &Tier0Dispatcher{
		Registry:        NewRegistry(),
		OwnerKeyActions: fake,
		GetStatus: func() SystemStatus {
			return SystemStatus{
				OwnerKeyApproval: &OwnerKeyApprovalPending{
					RequestID: validUUID,
					ExpiresAt: "2026-12-28T12:15:00Z",
				},
			}
		},
	}

	// 1. system.status exposes OwnerKeyApproval pending metadata.
	statusReq, _ := json.Marshal(Request{V: ProtocolVersion, ID: validUUID, Cmd: "system.status"})
	statusResp := disp.Handle(statusReq)
	if !statusResp.OK {
		t.Fatalf("system.status failed: %+v", statusResp.Error)
	}
	var st SystemStatus
	if err := json.Unmarshal(statusResp.Result, &st); err != nil {
		t.Fatalf("unmarshal status: %v", err)
	}
	if st.OwnerKeyApproval == nil || st.OwnerKeyApproval.RequestID != validUUID {
		t.Fatalf("OwnerKeyApproval = %+v, want request_id=%s", st.OwnerKeyApproval, validUUID)
	}

	// 2. owner_key.approve rejects non-UUID request_id.
	badReq, _ := json.Marshal(Request{
		V:    ProtocolVersion,
		ID:   validUUID,
		Cmd:  "owner_key.approve",
		Args: json.RawMessage(`{"request_id":"not-a-uuid"}`),
	})
	badResp := disp.Handle(badReq)
	if badResp.OK || badResp.Error == nil || badResp.Error.Code != ErrBadRequest {
		t.Fatalf("bad request_id response = %+v, want E_BAD_REQUEST", badResp)
	}

	// 3. owner_key.approve dispatches valid UUID to OwnerKeyActions.
	okReq, _ := json.Marshal(Request{
		V:    ProtocolVersion,
		ID:   validUUID,
		Cmd:  "owner_key.approve",
		Args: json.RawMessage(`{"request_id":"` + validUUID + `"}`),
	})
	okResp := disp.Handle(okReq)
	if !okResp.OK {
		t.Fatalf("owner_key.approve failed: %+v", okResp.Error)
	}
	if fake.gotReqID != validUUID {
		t.Fatalf("gotReqID = %q, want %q", fake.gotReqID, validUUID)
	}

	// 4. owner_key.approve is Tier1 so AdminPipe must reject it.
	reg := NewRegistry()
	if _, _, err := reg.Resolve(AdminPipe, &Request{
		V:    ProtocolVersion,
		ID:   validUUID,
		Cmd:  "owner_key.approve",
		Args: json.RawMessage(`{"request_id":"` + validUUID + `"}`),
	}); err == nil || err.Code != ErrUnknownCmd {
		t.Fatalf("AdminPipe resolve err = %+v, want E_UNKNOWN_CMD", err)
	}
}
