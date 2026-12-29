// SPDX-License-Identifier: AGPL-3.0-only

package ai_posture

import (
	"encoding/binary"
	"testing"
)

// buildV4Row builds one MIB_TCPROW_OWNER_PID exactly as the Windows SDK lays it out.
func buildV4Row(state uint32, ip [4]byte, port uint16, remotePort uint16, pid uint32) []byte {
	row := make([]byte, tcpRowSizeV4)
	binary.LittleEndian.PutUint32(row[0:4], state)
	copy(row[4:8], ip[:])
	binary.BigEndian.PutUint16(row[8:10], port)
	binary.BigEndian.PutUint16(row[16:18], remotePort)
	binary.LittleEndian.PutUint32(row[20:24], pid)
	return row
}

func buildV6Row(state uint32, ip [16]byte, port uint16, pid uint32) []byte {
	row := make([]byte, tcpRowSizeV6)
	copy(row[0:16], ip[:])
	binary.BigEndian.PutUint16(row[20:22], port)
	binary.LittleEndian.PutUint32(row[48:52], state)
	binary.LittleEndian.PutUint32(row[52:56], pid)
	return row
}

func tableOf(rows ...[]byte) []byte {
	buf := make([]byte, 4)
	binary.LittleEndian.PutUint32(buf, uint32(len(rows)))
	for _, r := range rows {
		buf = append(buf, r...)
	}
	return buf
}

func TestParseTcpTableV4ListenOnly(t *testing.T) {
	buf := tableOf(
		buildV4Row(mibTcpStateListen, [4]byte{0, 0, 0, 0}, 11434, 0, 4242),
		buildV4Row(5, [4]byte{10, 0, 0, 5}, 50000, 443, 77), // ESTABLISHED, ignored
		buildV4Row(mibTcpStateListen, [4]byte{127, 0, 0, 1}, 1234, 0, 88),
	)
	got, err := parseTcpTable(buf, familyINET)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("want 2 listeners, got %d: %+v", len(got), got)
	}
	if got[0].LocalIP != "0.0.0.0" || got[0].Port != 11434 || got[0].PID != 4242 {
		t.Fatalf("first listener wrong: %+v", got[0])
	}
	if got[1].LocalIP != "127.0.0.1" || got[1].Port != 1234 || got[1].PID != 88 {
		t.Fatalf("second listener wrong: %+v", got[1])
	}
}

func TestParseTcpTableV6RowsDoNotDrift(t *testing.T) {
	var any6, loop6 [16]byte
	loop6[15] = 1
	buf := tableOf(
		buildV6Row(mibTcpStateListen, any6, 11434, 100),
		buildV6Row(mibTcpStateListen, loop6, 8080, 200),
		buildV6Row(mibTcpStateListen, any6, 1234, 300),
	)
	got, err := parseTcpTable(buf, familyINET6)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 3 {
		t.Fatalf("want 3 listeners, got %d", len(got))
	}
	want := []struct {
		ip   string
		port uint16
		pid  int
	}{{"::", 11434, 100}, {"::1", 8080, 200}, {"::", 1234, 300}}
	for i, w := range want {
		if got[i].LocalIP != w.ip || got[i].Port != w.port || got[i].PID != w.pid {
			t.Fatalf("row %d drifted: %+v want %+v", i, got[i], w)
		}
	}
}

func TestParseTcpTableHeaderCountNotTrusted(t *testing.T) {
	buf := tableOf(buildV4Row(mibTcpStateListen, [4]byte{0, 0, 0, 0}, 80, 0, 1))
	binary.LittleEndian.PutUint32(buf[:4], 0xFFFFFFFF) // claims billions of rows
	got, err := parseTcpTable(buf, familyINET)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 {
		t.Fatalf("want 1 listener from the bytes actually present, got %d", len(got))
	}
}

func TestParseTcpTableShortAndUnknownFamily(t *testing.T) {
	if got, _ := parseTcpTable([]byte{1, 0}, familyINET); got != nil {
		t.Fatal("short buffer must return nothing")
	}
	if got, _ := parseTcpTable(tableOf(), 99); got != nil {
		t.Fatal("unknown family must return nothing")
	}
}
