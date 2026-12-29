// SPDX-License-Identifier: AGPL-3.0-only

package ai_posture

import (
	"encoding/binary"
	"net"
)

// Address families used by GetExtendedTcpTable.
const (
	familyINET  = 2
	familyINET6 = 23
)

const (
	// mibTcpStateListen is MIB_TCP_STATE_LISTEN.
	mibTcpStateListen = 2
	// tcpRowSizeV4 is sizeof(MIB_TCPROW_OWNER_PID): dwState, dwLocalAddr,
	// dwLocalPort, dwRemoteAddr, dwRemotePort, dwOwningPid (6 DWORDs).
	tcpRowSizeV4 = 24
	// tcpRowSizeV6 is sizeof(MIB_TCP6ROW_OWNER_PID): ucLocalAddr[16],
	// dwLocalScopeId, dwLocalPort, ucRemoteAddr[16], dwRemoteScopeId,
	// dwRemotePort, dwState, dwOwningPid.
	tcpRowSizeV6 = 56
	// maxTCPListeners bounds the result size.
	maxTCPListeners = 4096
)

// parseTcpTable parses a MIB_TCPTABLE_OWNER_PID or MIB_TCP6TABLE_OWNER_PID
// buffer by explicit byte offsets (no unsafe casts). Only LISTEN rows are
// returned. The row count in the header is never trusted beyond what the buffer
// can hold.
func parseTcpTable(buf []byte, family uint32) ([]TCPListener, error) {
	if len(buf) < 4 {
		return nil, nil
	}
	var rowSize int
	switch family {
	case familyINET:
		rowSize = tcpRowSizeV4
	case familyINET6:
		rowSize = tcpRowSizeV6
	default:
		return nil, nil
	}
	num := int(binary.LittleEndian.Uint32(buf[:4]))
	if maxRows := (len(buf) - 4) / rowSize; num > maxRows {
		num = maxRows
	}
	out := []TCPListener{}
	for i := 0; i < num && len(out) < maxTCPListeners; i++ {
		row := buf[4+i*rowSize : 4+(i+1)*rowSize]
		switch family {
		case familyINET:
			if binary.LittleEndian.Uint32(row[0:4]) != mibTcpStateListen {
				continue
			}
			out = append(out, TCPListener{
				LocalIP: net.IP(row[4:8]).String(),
				Port:    binary.BigEndian.Uint16(row[8:10]),
				PID:     int(binary.LittleEndian.Uint32(row[20:24])), // #nosec G115 -- PID is bounded by the uint32 range and fits int on 64 bit.
			})
		case familyINET6:
			if binary.LittleEndian.Uint32(row[48:52]) != mibTcpStateListen {
				continue
			}
			out = append(out, TCPListener{
				LocalIP: net.IP(row[0:16]).String(),
				Port:    binary.BigEndian.Uint16(row[20:22]),
				PID:     int(binary.LittleEndian.Uint32(row[52:56])), // #nosec G115 -- PID is bounded by the uint32 range and fits int on 64 bit.
			})
		}
	}
	return out, nil
}
