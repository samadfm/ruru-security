// SPDX-License-Identifier: AGPL-3.0-only
package ipc

// Code is a stable IPC error code from docs/IPC.md section 6.
type Code string

// Error codes. Clients may rely on these values; never rename them.
const (
	ErrBadRequest      Code = "E_BAD_REQUEST"
	ErrUnknownCmd      Code = "E_UNKNOWN_CMD"
	ErrNotElevated     Code = "E_NOT_ELEVATED"
	ErrRateLimit       Code = "E_RATE_LIMIT"
	ErrNotFound        Code = "E_NOT_FOUND"
	ErrConflict        Code = "E_CONFLICT"
	ErrProtectedTarget Code = "E_PROTECTED_TARGET"
	ErrTamperProtected Code = "E_TAMPER_PROTECTED"
	ErrTooLarge        Code = "E_TOO_LARGE"
	ErrBusy            Code = "E_BUSY"
	ErrAccess          Code = "E_ACCESS"
	ErrInternal        Code = "E_INTERNAL"
)

// Error is an IPC failure that is safe to return to a client.
//
// Message must never contain internal paths, stack traces or raw Windows
// error text (docs/IPC.md section 2). Use only fixed, human readable text
// built from validated input names, never from input values.
type Error struct {
	Code    Code   `json:"code"`
	Message string `json:"message"`
}

func (e *Error) Error() string {
	return string(e.Code) + ": " + e.Message
}

// NewError constructs a safe IPC error with a fixed code and human-readable message.
func NewError(code Code, msg string) *Error {
	return &Error{Code: code, Message: msg}
}

func newErr(code Code, msg string) *Error {
	return &Error{Code: code, Message: msg}
}

func badRequest(msg string) *Error {
	return newErr(ErrBadRequest, msg)
}
