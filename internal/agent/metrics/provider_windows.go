//go:build windows

// SPDX-License-Identifier: AGPL-3.0-only
package metrics

import (
	"sync"
	"syscall"
	"time"
	"unicode/utf16"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	driveFixed                = 3
	processQueryLimitedInfo   = 0x1000
	pdhFmtDouble              = 0x00000200
	pdhFmtNoCap100            = 0x00008000
	ifTypeSoftwareLoopback    = 24
	ifOperStatusUp            = 1
	mibIfRow2Size             = 1352
	mibIfRow2TypeOffset       = 552
	mibIfRow2OperStatusOffset = 1184
	mibIfRow2InOctetsOffset   = 1216
	mibIfRow2OutOctetsOffset  = 1280
)

var (
	kernel32DLL                 = windows.NewLazySystemDLL("kernel32.dll")
	procGetSystemTimes          = kernel32DLL.NewProc("GetSystemTimes")
	procGlobalMemoryStatusEx    = kernel32DLL.NewProc("GlobalMemoryStatusEx")
	procGetTickCount64          = kernel32DLL.NewProc("GetTickCount64")
	procGetLogicalDriveStringsW = kernel32DLL.NewProc("GetLogicalDriveStringsW")
	procGetDriveTypeW           = kernel32DLL.NewProc("GetDriveTypeW")
	procGetDiskFreeSpaceExW     = kernel32DLL.NewProc("GetDiskFreeSpaceExW")
	procK32GetProcessMemoryInfo = kernel32DLL.NewProc("K32GetProcessMemoryInfo")

	iphlpapiDLL      = windows.NewLazySystemDLL("iphlpapi.dll")
	procGetIfTable2  = iphlpapiDLL.NewProc("GetIfTable2")
	procFreeMibTable = iphlpapiDLL.NewProc("FreeMibTable")

	pdhDLL                        = windows.NewLazySystemDLL("pdh.dll")
	procPdhOpenQueryW             = pdhDLL.NewProc("PdhOpenQueryW")
	procPdhAddEnglishCounterW     = pdhDLL.NewProc("PdhAddEnglishCounterW")
	procPdhCollectQueryData       = pdhDLL.NewProc("PdhCollectQueryData")
	procPdhGetFormattedCounterVal = pdhDLL.NewProc("PdhGetFormattedCounterValue")
	procPdhCloseQuery             = pdhDLL.NewProc("PdhCloseQuery")
)

type memoryStatusEx struct {
	length               uint32
	memoryLoad           uint32
	totalPhys            uint64
	availPhys            uint64
	totalPageFile        uint64
	availPageFile        uint64
	totalVirtual         uint64
	availVirtual         uint64
	availExtendedVirtual uint64
}

type processMemoryCounters struct {
	cb                         uint32
	pageFaultCount             uint32
	peakWorkingSetSize         uintptr
	workingSetSize             uintptr
	quotaPeakPagedPoolUsage    uintptr
	quotaPagedPoolUsage        uintptr
	quotaPeakNonPagedPoolUsage uintptr
	quotaNonPagedPoolUsage     uintptr
	pagefileUsage              uintptr
	peakPagefileUsage          uintptr
}

type pdhFmtCounterValueDouble struct {
	cStatus uint32
	_       uint32
	double  float64
}

// WindowsProvider samples endpoint performance directly from Win32 and PDH APIs
// without spawning child processes.
type WindowsProvider struct {
	mu sync.Mutex

	hasPrevCPU bool
	prevIdle   uint64
	prevKernel uint64
	prevUser   uint64

	hasPrevNet bool
	prevNetAt  time.Time
	prevNetIn  uint64
	prevNetOut uint64

	prevProcCPU map[uint32]uint64

	pdhInit   bool
	pdhQuery  uintptr
	pdhDiskRd uintptr
	pdhDiskWr uintptr
	pdhPrimed bool
}

// NewOSProvider returns the native Windows performance metrics provider.
func NewOSProvider() Provider {
	return &WindowsProvider{
		prevProcCPU: make(map[uint32]uint64),
	}
}

// Close releases any open PDH query handle.
func (p *WindowsProvider) Close() {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.pdhQuery != 0 {
		_, _, _ = procPdhCloseQuery.Call(p.pdhQuery)
		p.pdhQuery = 0
		p.pdhDiskRd = 0
		p.pdhDiskWr = 0
		p.pdhInit = false
		p.pdhPrimed = false
	}
}

// Sample reads CPU, RAM, fixed disks, disk I/O, network I/O, uptime, and top 5
// processes by CPU and by memory.
func (p *WindowsProvider) Sample(now time.Time) (Sample, error) {
	p.mu.Lock()
	defer p.mu.Unlock()

	cpuPct := p.sampleCPU()
	ramUsed, ramTotal := sampleMemory()
	disks := sampleDisks()
	diskRead, diskWrite := p.sampleDiskIO()
	netIn, netOut := p.sampleNetworkIO(now)
	uptime := sampleUptimeSeconds()
	topCPU, topMem := p.sampleTopProcesses()

	return Sample{
		SampledAt:       now.UTC(),
		CPUPct:          cpuPct,
		RAMUsedBytes:    ramUsed,
		RAMTotalBytes:   ramTotal,
		Disks:           disks,
		DiskReadBPS:     diskRead,
		DiskWriteBPS:    diskWrite,
		NetInBPS:        netIn,
		NetOutBPS:       netOut,
		UptimeSeconds:   uptime,
		TopCPUProcesses: topCPU,
		TopMemProcesses: topMem,
	}, nil
}

func filetimeToUint64(ft windows.Filetime) uint64 {
	return uint64(ft.HighDateTime)<<32 | uint64(ft.LowDateTime)
}

func (p *WindowsProvider) sampleCPU() float64 {
	var idle, kernel, user windows.Filetime
	r1, _, _ := procGetSystemTimes.Call( // #nosec G103 -- pointer to a local variable passed to a Windows API call that does not retain it.
		uintptr(unsafe.Pointer(&idle)),   // #nosec G103 -- pointer to a local variable passed to a Windows API call that does not retain it.
		uintptr(unsafe.Pointer(&kernel)), // #nosec G103 -- pointer to a local variable passed to a Windows API call that does not retain it.
		uintptr(unsafe.Pointer(&user)),   // #nosec G103 -- pointer to a local variable passed to a Windows API call that does not retain it.
	)
	if r1 == 0 {
		return 0
	}
	curIdle := filetimeToUint64(idle)
	curKernel := filetimeToUint64(kernel)
	curUser := filetimeToUint64(user)

	if !p.hasPrevCPU {
		p.hasPrevCPU = true
		p.prevIdle = curIdle
		p.prevKernel = curKernel
		p.prevUser = curUser
		return 0
	}
	dIdle := curIdle - p.prevIdle
	dKernel := curKernel - p.prevKernel
	dUser := curUser - p.prevUser
	p.prevIdle = curIdle
	p.prevKernel = curKernel
	p.prevUser = curUser

	total := dKernel + dUser
	if total == 0 || dIdle >= total {
		return 0
	}
	pct := float64(total-dIdle) * 100.0 / float64(total)
	if pct < 0 {
		return 0
	}
	if pct > 100 {
		return 100
	}
	return pct
}

func sampleMemory() (used, total uint64) {
	var ms memoryStatusEx
	ms.length = uint32(unsafe.Sizeof(ms))
	r1, _, _ := procGlobalMemoryStatusEx.Call(uintptr(unsafe.Pointer(&ms))) // #nosec G103 -- pointer to a local variable passed to a Windows API call that does not retain it.
	if r1 == 0 || ms.totalPhys == 0 {
		return 0, 0
	}
	if ms.availPhys >= ms.totalPhys {
		return 0, ms.totalPhys
	}
	return ms.totalPhys - ms.availPhys, ms.totalPhys
}

func sampleUptimeSeconds() uint64 {
	r1, _, _ := procGetTickCount64.Call()
	return uint64(r1) / 1000
}

func sampleDisks() []DiskUsage {
	buf := make([]uint16, 256)
	n, _, _ := procGetLogicalDriveStringsW.Call(uintptr(len(buf)), uintptr(unsafe.Pointer(&buf[0]))) // #nosec G103 -- pointer to a local variable passed to a Windows API call that does not retain it.
	if n == 0 || int(n) >= len(buf) {
		return nil
	}
	var out []DiskUsage
	start := 0
	for i := 0; i < int(n); i++ {
		if buf[i] != 0 {
			continue
		}
		if i > start {
			driveSlice := buf[start : i+1]
			dt, _, _ := procGetDriveTypeW.Call(uintptr(unsafe.Pointer(&driveSlice[0]))) // #nosec G103 -- pointer to a local variable passed to a Windows API call that does not retain it.
			if dt == driveFixed {
				var freeAvail, totalBytes, totalFree uint64
				ok, _, _ := procGetDiskFreeSpaceExW.Call( // #nosec G103 -- pointer to a local variable passed to a Windows API call that does not retain it.
					uintptr(unsafe.Pointer(&driveSlice[0])), // #nosec G103 -- pointer to a local variable passed to a Windows API call that does not retain it.
					uintptr(unsafe.Pointer(&freeAvail)),     // #nosec G103 -- pointer to a local variable passed to a Windows API call that does not retain it.
					uintptr(unsafe.Pointer(&totalBytes)),    // #nosec G103 -- pointer to a local variable passed to a Windows API call that does not retain it.
					uintptr(unsafe.Pointer(&totalFree)),     // #nosec G103 -- pointer to a local variable passed to a Windows API call that does not retain it.
				)
				if ok != 0 && totalBytes > 0 {
					used := uint64(0)
					if totalBytes > totalFree {
						used = totalBytes - totalFree
					}
					mount := string(utf16.Decode(buf[start:i]))
					if len(mount) >= 2 && mount[len(mount)-1] == '\\' {
						mount = mount[:len(mount)-1]
					}
					out = append(out, DiskUsage{
						Mount:      mount,
						UsedBytes:  used,
						TotalBytes: totalBytes,
					})
				}
			}
		}
		start = i + 1
	}
	return out
}

func (p *WindowsProvider) ensurePDH() bool {
	if p.pdhInit {
		return p.pdhQuery != 0
	}
	p.pdhInit = true
	var q uintptr
	r, _, _ := procPdhOpenQueryW.Call(0, 0, uintptr(unsafe.Pointer(&q))) // #nosec G103 -- pointer to a local variable passed to a Windows API call that does not retain it.
	if r != 0 || q == 0 {
		return false
	}
	rdPath, err := syscall.UTF16PtrFromString(`\PhysicalDisk(_Total)\Disk Read Bytes/sec`)
	if err != nil {
		_, _, _ = procPdhCloseQuery.Call(q)
		return false
	}
	wrPath, err := syscall.UTF16PtrFromString(`\PhysicalDisk(_Total)\Disk Write Bytes/sec`)
	if err != nil {
		_, _, _ = procPdhCloseQuery.Call(q)
		return false
	}
	var rdH, wrH uintptr
	r1, _, _ := procPdhAddEnglishCounterW.Call(q, uintptr(unsafe.Pointer(rdPath)), 0, uintptr(unsafe.Pointer(&rdH))) // #nosec G103 -- pointer to a local variable passed to a Windows API call that does not retain it.
	r2, _, _ := procPdhAddEnglishCounterW.Call(q, uintptr(unsafe.Pointer(wrPath)), 0, uintptr(unsafe.Pointer(&wrH))) // #nosec G103 -- pointer to a local variable passed to a Windows API call that does not retain it.
	if r1 != 0 || r2 != 0 {
		_, _, _ = procPdhCloseQuery.Call(q)
		return false
	}
	p.pdhQuery = q
	p.pdhDiskRd = rdH
	p.pdhDiskWr = wrH
	return true
}

func (p *WindowsProvider) sampleDiskIO() (readBPS, writeBPS uint64) {
	if !p.ensurePDH() {
		return 0, 0
	}
	r, _, _ := procPdhCollectQueryData.Call(p.pdhQuery)
	if r != 0 {
		return 0, 0
	}
	if !p.pdhPrimed {
		p.pdhPrimed = true
		return 0, 0
	}
	var rdVal, wrVal pdhFmtCounterValueDouble
	r1, _, _ := procPdhGetFormattedCounterVal.Call(p.pdhDiskRd, pdhFmtDouble|pdhFmtNoCap100, 0, uintptr(unsafe.Pointer(&rdVal))) // #nosec G103 -- pointer to a local variable passed to a Windows API call that does not retain it.
	r2, _, _ := procPdhGetFormattedCounterVal.Call(p.pdhDiskWr, pdhFmtDouble|pdhFmtNoCap100, 0, uintptr(unsafe.Pointer(&wrVal))) // #nosec G103 -- pointer to a local variable passed to a Windows API call that does not retain it.
	if r1 == 0 && rdVal.cStatus == 0 && rdVal.double > 0 {
		readBPS = uint64(rdVal.double)
	}
	if r2 == 0 && wrVal.cStatus == 0 && wrVal.double > 0 {
		writeBPS = uint64(wrVal.double)
	}
	return readBPS, writeBPS
}

func (p *WindowsProvider) sampleNetworkIO(now time.Time) (inBPS, outBPS uint64) {
	var tablePtr unsafe.Pointer
	r, _, _ := procGetIfTable2.Call(uintptr(unsafe.Pointer(&tablePtr))) // #nosec G103 -- pointer to a local variable passed to a Windows API call that does not retain it.
	if r != 0 || tablePtr == nil {
		return 0, 0
	}
	defer func() { _, _, _ = procFreeMibTable.Call(uintptr(tablePtr)) }()

	// MIB_IF_TABLE2 starts with ULONG NumEntries (4 bytes) + 4 bytes padding,
	// followed by NumEntries * MIB_IF_ROW2 (1352 bytes each).
	numEntries := *(*uint32)(tablePtr)
	if numEntries > 4096 {
		numEntries = 4096
	}
	base := unsafe.Add(tablePtr, 8)
	var totalIn, totalOut uint64
	for i := uint32(0); i < numEntries; i++ {
		row := unsafe.Add(base, int(i)*mibIfRow2Size)
		ifType := *(*uint32)(unsafe.Add(row, mibIfRow2TypeOffset))
		if ifType == ifTypeSoftwareLoopback {
			continue
		}
		oper := *(*uint32)(unsafe.Add(row, mibIfRow2OperStatusOffset))
		if oper != ifOperStatusUp {
			continue
		}
		totalIn += *(*uint64)(unsafe.Add(row, mibIfRow2InOctetsOffset))
		totalOut += *(*uint64)(unsafe.Add(row, mibIfRow2OutOctetsOffset))
	}

	if !p.hasPrevNet {
		p.hasPrevNet = true
		p.prevNetAt = now
		p.prevNetIn = totalIn
		p.prevNetOut = totalOut
		return 0, 0
	}
	elapsed := now.Sub(p.prevNetAt).Seconds()
	dIn := uint64(0)
	if totalIn > p.prevNetIn {
		dIn = totalIn - p.prevNetIn
	}
	dOut := uint64(0)
	if totalOut > p.prevNetOut {
		dOut = totalOut - p.prevNetOut
	}
	p.prevNetAt = now
	p.prevNetIn = totalIn
	p.prevNetOut = totalOut
	if elapsed <= 0.1 {
		return 0, 0
	}
	return uint64(float64(dIn) / elapsed), uint64(float64(dOut) / elapsed)
}

func (p *WindowsProvider) sampleTopProcesses() (topCPU, topMem []ProcessStat) {
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return nil, nil
	}
	defer func() { _ = windows.CloseHandle(snap) }()

	var entry windows.ProcessEntry32
	entry.Size = uint32(unsafe.Sizeof(entry))
	if err := windows.Process32First(snap, &entry); err != nil {
		return nil, nil
	}

	nextCPU := make(map[uint32]uint64, len(p.prevProcCPU))
	var cpuRanked []RankedProcess
	var memRanked []RankedProcess

	for {
		pid := entry.ProcessID
		if pid != 0 {
			name := windows.UTF16ToString(entry.ExeFile[:])
			h, openErr := windows.OpenProcess(processQueryLimitedInfo, false, pid)
			if openErr == nil {
				var createT, exitT, kernelT, userT windows.Filetime
				if windows.GetProcessTimes(h, &createT, &exitT, &kernelT, &userT) == nil {
					total := filetimeToUint64(kernelT) + filetimeToUint64(userT)
					nextCPU[pid] = total
					if prev, ok := p.prevProcCPU[pid]; ok && total > prev {
						cpuRanked = append(cpuRanked, RankedProcess{
							Name:  name,
							PID:   pid,
							Score: total - prev,
						})
					}
				}
				var pmc processMemoryCounters
				pmc.cb = uint32(unsafe.Sizeof(pmc))
				ok, _, _ := procK32GetProcessMemoryInfo.Call( // #nosec G103 -- pointer to a local variable passed to a Windows API call that does not retain it.
					uintptr(h),
					uintptr(unsafe.Pointer(&pmc)), // #nosec G103 -- pointer to a local variable passed to a Windows API call that does not retain it.
					uintptr(pmc.cb),
				)
				if ok != 0 && pmc.workingSetSize > 0 {
					memRanked = append(memRanked, RankedProcess{
						Name:  name,
						PID:   pid,
						Score: uint64(pmc.workingSetSize),
					})
				}
				_ = windows.CloseHandle(h)
			}
		}
		if err := windows.Process32Next(snap, &entry); err != nil {
			break
		}
	}

	p.prevProcCPU = nextCPU
	return SelectTopProcesses(cpuRanked, MaxTopProcesses), SelectTopProcesses(memRanked, MaxTopProcesses)
}
