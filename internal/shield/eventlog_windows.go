//go:build windows

// SPDX-License-Identifier: AGPL-3.0-only
package shield

import (
	"context"
	"fmt"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	evtQueryChannelPath      = 0x1
	evtQueryReverseDirection = 0x200
	evtRenderEventXml        = 1
	errInsufficientBuffer    = 122
	errNoMoreItems           = 259

	// Query last 30 days (2592000000 ms) of Defender scan, threat, and signature events.
	defenderOperationalXPath = `*[System[(EventID=1000 or EventID=1001 or EventID=1002 or EventID=1116 or EventID=1117 or EventID=2000 or EventID=2001) and TimeCreated[timediff(@SystemTime) <= 2592000000]]]`
)

var (
	modWevtapi    = windows.NewLazySystemDLL("wevtapi.dll")
	procEvtQuery  = modWevtapi.NewProc("EvtQuery")
	procEvtNext   = modWevtapi.NewProc("EvtNext")
	procEvtRender = modWevtapi.NewProc("EvtRender")
	procEvtClose  = modWevtapi.NewProc("EvtClose")
)

// ReadDefenderOperationalLog reads the last 30 days of Microsoft Defender
// Operational events (1000, 1001, 1002, 1116, 1117, 2000, 2001) using pure Go
// wevtapi.dll calls (zero PowerShell).
func ReadDefenderOperationalLog(ctx context.Context) (DefenderLogSnapshot, error) {
	if err := ctx.Err(); err != nil {
		return DefenderLogSnapshot{}, err
	}
	chanPtr, err := windows.UTF16PtrFromString(DefenderOperationalChannel)
	if err != nil {
		return DefenderLogSnapshot{}, err
	}
	queryPtr, err := windows.UTF16PtrFromString(defenderOperationalXPath)
	if err != nil {
		return DefenderLogSnapshot{}, err
	}

	// #nosec G103 -- passing UTF-16 channel and XPath query pointers to Win32 EvtQuery.
	hQuery, _, callErr := procEvtQuery.Call(
		0,
		uintptr(unsafe.Pointer(chanPtr)),
		uintptr(unsafe.Pointer(queryPtr)),
		evtQueryChannelPath|evtQueryReverseDirection,
	)
	if hQuery == 0 {
		return DefenderLogSnapshot{}, fmt.Errorf("shield: EvtQuery failed: %w", callErr)
	}
	defer func() { _, _, _ = procEvtClose.Call(hQuery) }()

	const (
		batchSize = 32
		maxEvents = 200
	)
	var parsed []ParsedDefenderEvent
	handles := make([]uintptr, batchSize)

	for len(parsed) < maxEvents {
		if err := ctx.Err(); err != nil {
			return BuildDefenderLogSnapshot(parsed), err
		}
		var returned uint32
		// #nosec G103 -- passing handle slice and output count pointer to Win32 EvtNext.
		ok, _, nextErr := procEvtNext.Call(
			hQuery,
			uintptr(len(handles)),
			uintptr(unsafe.Pointer(&handles[0])),
			2000, // 2s timeout
			0,
			uintptr(unsafe.Pointer(&returned)),
		)
		if ok == 0 {
			if errno, ok := nextErr.(windows.Errno); ok && errno == errNoMoreItems {
				break
			}
			break
		}
		for i := uint32(0); i < returned; i++ {
			hEv := handles[i]
			if hEv == 0 {
				continue
			}
			if xmlStr, err := renderEventXML(hEv); err == nil {
				if ev, err := ParseDefenderEventXML(xmlStr); err == nil {
					parsed = append(parsed, ev)
				}
			}
			_, _, _ = procEvtClose.Call(hEv)
			if len(parsed) >= maxEvents {
				// Close remaining handles in batch.
				for j := i + 1; j < returned; j++ {
					if handles[j] != 0 {
						_, _, _ = procEvtClose.Call(handles[j])
					}
				}
				break
			}
		}
		if returned == 0 {
			break
		}
	}

	return BuildDefenderLogSnapshot(parsed), nil
}

func renderEventXML(hEvent uintptr) (string, error) {
	var bufUsed uint32
	var propCount uint32
	// #nosec G103 -- querying required XML buffer size from Win32 EvtRender.
	_, _, callErr := procEvtRender.Call(
		0,
		hEvent,
		evtRenderEventXml,
		0,
		0,
		uintptr(unsafe.Pointer(&bufUsed)),
		uintptr(unsafe.Pointer(&propCount)),
	)
	if bufUsed == 0 || bufUsed > 256*1024 {
		return "", fmt.Errorf("EvtRender size query failed: %v", callErr)
	}
	u16Len := (bufUsed + 1) / 2
	buf := make([]uint16, u16Len)
	// #nosec G103 -- rendering UTF-16 event XML into bounded Go slice.
	ok, _, renderErr := procEvtRender.Call(
		0,
		hEvent,
		evtRenderEventXml,
		uintptr(bufUsed),
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(unsafe.Pointer(&bufUsed)),
		uintptr(unsafe.Pointer(&propCount)),
	)
	if ok == 0 {
		return "", renderErr
	}
	return windows.UTF16ToString(buf), nil
}
