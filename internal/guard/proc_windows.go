//go:build windows

// SPDX-License-Identifier: AGPL-3.0-only
package guard

import (
	"fmt"
	"os"
	"time"

	"golang.org/x/sys/windows"
)

type windowsProcessHandle struct {
	h windows.Handle
}

func (p *windowsProcessHandle) StartTime() (time.Time, error) {
	var creation, exit, kernel, user windows.Filetime
	if err := windows.GetProcessTimes(p.h, &creation, &exit, &kernel, &user); err != nil {
		return time.Time{}, err
	}
	return time.Unix(0, creation.Nanoseconds()).UTC(), nil
}

func (p *windowsProcessHandle) ImagePath() (string, error) {
	const bufLen uint32 = 1024
	buf := make([]uint16, bufLen)
	size := bufLen
	if err := windows.QueryFullProcessImageName(p.h, 0, &buf[0], &size); err != nil {
		return "", err
	}
	return windows.UTF16ToString(buf[:size]), nil
}

func (p *windowsProcessHandle) Terminate() error {
	return windows.TerminateProcess(p.h, 1)
}

func (p *windowsProcessHandle) Close() error {
	if p.h == 0 {
		return nil
	}
	err := windows.CloseHandle(p.h)
	p.h = 0
	return err
}

type windowsProcessOpener struct{}

// NewOSProcessOpener returns the native Windows process opener and non-reparse hasher.
func NewOSProcessOpener() ProcessOpener {
	return windowsProcessOpener{}
}

func (windowsProcessOpener) OpenProcess(pid uint32) (ProcessHandle, error) {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION|windows.PROCESS_TERMINATE, false, pid)
	if err != nil {
		return nil, err
	}
	return &windowsProcessHandle{h: h}, nil
}

func (windowsProcessOpener) HashFileNoReparse(path string) (string, error) {
	f, err := openFileNoReparse(path)
	if err != nil {
		return "", err
	}
	defer func() { _ = f.Close() }()
	sum, _, err := hashReaderSHA256(f)
	if err != nil {
		return "", fmt.Errorf("hash %s: %w", path, err)
	}
	return sum, nil
}

// openFileNoReparse opens a regular file on Windows without following symlinks
// or reparse points (FILE_FLAG_OPEN_REPARSE_POINT) and rejects directories or
// reparse points before returning the single handle.
func openFileNoReparse(path string) (*os.File, error) {
	pathPtr, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	h, err := windows.CreateFile(
		pathPtr,
		windows.GENERIC_READ,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_DELETE,
		nil,
		windows.OPEN_EXISTING,
		windows.FILE_ATTRIBUTE_NORMAL|windows.FILE_FLAG_OPEN_REPARSE_POINT,
		0,
	)
	if err != nil {
		return nil, err
	}

	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &info); err != nil {
		_ = windows.CloseHandle(h)
		return nil, err
	}
	if (info.FileAttributes & windows.FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
		_ = windows.CloseHandle(h)
		return nil, fmt.Errorf("%w: %s", ErrReparsePointRefused, path)
	}
	if (info.FileAttributes & windows.FILE_ATTRIBUTE_DIRECTORY) != 0 {
		_ = windows.CloseHandle(h)
		return nil, fmt.Errorf("%w: %s is a directory", ErrInvalidQuarantinePath, path)
	}

	return os.NewFile(uintptr(h), path), nil
}

// ensureQuarantineDirSystemACL creates dir and restricts its DACL exclusively
// to NT AUTHORITY\SYSTEM (D:P(A;OICI;FA;;;SY)) when running elevated, or falls
// back to regular directory creation when requested in non-elevated tests.
func ensureQuarantineDirSystemACL(dir string, enforceSystemACL bool) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if !enforceSystemACL {
		return nil
	}
	sd, err := windows.SecurityDescriptorFromString("D:P(A;OICI;FA;;;SY)")
	if err != nil {
		return err
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	return windows.SetNamedSecurityInfo(
		dir,
		windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
		nil, nil, dacl, nil,
	)
}
