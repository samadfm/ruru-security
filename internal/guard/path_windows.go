//go:build windows

// SPDX-License-Identifier: AGPL-3.0-only
package guard

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	// maxFullPath is the maximum full path length we accept.
	// Windows supports up to 32,767 characters with long path support enabled.
	maxFullPath = 32767

	driveRemovable = 2
	driveFixed     = 3
)

var (
	modKernel32Path            = windows.NewLazySystemDLL("kernel32.dll")
	procGetDriveTypeW          = modKernel32Path.NewProc("GetDriveTypeW")
	procGetFinalPathNameByHdlW = modKernel32Path.NewProc("GetFinalPathNameByHandleW")
)

// ErrPathNotAllowed is returned when a path is not within allowed roots.
var ErrPathNotAllowed = errors.New("path is not within allowed roots")

// ErrPathTraversal is returned when a path contains traversal sequences.
var ErrPathTraversal = errors.New("path contains traversal sequences")

// ErrPathReparsePoint is returned when a path contains a reparse point.
var ErrPathReparsePoint = errors.New("path contains reparse point or junction")

// AllowedRoots defines the allowed root directories for file operations.
// These are the only locations where the agent will operate on files.
var (
	allowedRoots []string
	rootsInit    sync.Once
	rootsMu      sync.RWMutex
)

func initAllowedRoots() {
	roots := []string{
		// ProgramData locations for Defender and agent data
		filepath.Join(os.Getenv("PROGRAMDATA"), "Microsoft", "Windows Defender"),
		filepath.Join(os.Getenv("PROGRAMFILES"), "Windows Defender"),
		// User profile temp directories
		filepath.Join(os.Getenv("USERPROFILE"), "AppData", "Local", "Temp"),
		filepath.Join(os.Getenv("TEMP")),
		// User directories
		"C:\\Users",
		// Program locations
		"C:\\ProgramData",
		"C:\\Program Files",
		"C:\\Program Files (x86)",
		// Agent's own data directory (will be populated at runtime)
	}
	// Filter out empty strings from unset environment variables
	filtered := roots[:0]
	for _, r := range roots {
		if r != "" {
			filtered = append(filtered, r)
		}
	}
	rootsMu.Lock()
	allowedRoots = filtered
	rootsMu.Unlock()
}

// getAllowedRoots returns a copy of the allowed roots, initializing them on first call.
// The caller must not modify the returned slice.
func getAllowedRoots() []string {
	rootsInit.Do(initAllowedRoots)
	rootsMu.RLock()
	defer rootsMu.RUnlock()
	return append([]string(nil), allowedRoots...)
}

// GetAllowedRoots returns a copy of the current allowed roots for testing.
func GetAllowedRoots() []string {
	rootsInit.Do(initAllowedRoots)
	rootsMu.RLock()
	defer rootsMu.RUnlock()
	return append([]string(nil), allowedRoots...)
}

// SetAllowedRoots updates the allowed roots at runtime (e.g., to add agent data dir).
// It replaces the entire allowed roots list with a copy of the provided slice.
func SetAllowedRoots(roots []string) {
	rootsInit.Do(initAllowedRoots)
	rootsMu.Lock()
	defer rootsMu.Unlock()
	allowedRoots = append([]string(nil), roots...)
}

// AddAllowedRoot adds a single allowed root at runtime.
func AddAllowedRoot(root string) {
	if root == "" {
		return
	}
	rootsInit.Do(initAllowedRoots)
	rootsMu.Lock()
	defer rootsMu.Unlock()
	allowedRoots = append(allowedRoots, root)
}

// ResolveAndValidatePath canonicalizes a path, resolves all junctions/symlinks,
// and verifies it is within the allowed roots. Returns the canonical path.
func ResolveAndValidatePath(rawPath string) (string, error) {
	trimmed := strings.TrimSpace(rawPath)
	if trimmed == "" {
		return "", errors.New("path is empty")
	}
	if len(trimmed) > maxFullPath {
		return "", fmt.Errorf("path exceeds maximum length of %d", maxFullPath)
	}
	if !utf16Valid(trimmed) {
		return "", errors.New("path contains invalid UTF-16 sequences")
	}

	// Clean the path (removes .. and . but does not resolve symlinks)
	cleaned := filepath.Clean(trimmed)

	// Verify no traversal sequences remain after cleaning
	if strings.Contains(cleaned, "..") {
		return "", ErrPathTraversal
	}

	// Must be absolute path on local drive
	if !filepath.IsAbs(cleaned) {
		return "", errors.New("path must be absolute")
	}
	if len(cleaned) < 3 || cleaned[1] != ':' || cleaned[2] != '\\' {
		return "", errors.New("path must be on a local drive (e.g., C:\\)")
	}

	// Check drive type is fixed or removable
	driveRoot := strings.ToUpper(cleaned[:3])
	drivePtr, err := windows.UTF16PtrFromString(driveRoot)
	if err != nil {
		return "", err
	}
	// #nosec G103 -- Windows API interop requires unsafe.Pointer for syscall parameter passing.
	dt, _, _ := procGetDriveTypeW.Call(uintptr(unsafe.Pointer(drivePtr)))
	if dt != driveFixed && dt != driveRemovable {
		return "", errors.New("only local fixed or removable drives are allowed")
	}

	// Open handle without following reparse points and get final canonical path
	finalPath, err := getFinalPathNoReparse(cleaned)
	if err != nil {
		return "", fmt.Errorf("failed to resolve canonical path: %w", err)
	}

	// Verify the final path matches our cleaned path (no symlink/junction tricks)
	if !strings.EqualFold(filepath.Clean(finalPath), filepath.Clean(cleaned)) {
		return "", ErrPathReparsePoint
	}

	// Check against allowed roots
	if !isPathUnderAllowedRoots(finalPath) {
		return "", ErrPathNotAllowed
	}

	return finalPath, nil
}

// getFinalPathNoReparse opens a file/directory without following reparse points
// and returns the canonical DOS path via GetFinalPathNameByHandleW.
func getFinalPathNoReparse(path string) (string, error) {
	pathPtr, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return "", err
	}
	const (
		fileFlagBackupSemantics  = 0x02000000
		fileFlagOpenReparsePoint = 0x00200000
		fileReadAttributes       = 0x00000080
	)
	h, err := windows.CreateFile(
		pathPtr,
		fileReadAttributes,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil,
		windows.OPEN_EXISTING,
		fileFlagBackupSemantics|fileFlagOpenReparsePoint,
		0,
	)
	if err != nil {
		return "", err
	}
	defer func() { _ = windows.CloseHandle(h) }()

	// The handle was opened without following reparse points, so a junction or
	// symlink in the last path component is visible here and must be refused.
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &info); err != nil {
		return "", err
	}
	if info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return "", ErrPathReparsePoint
	}

	buf := make([]uint16, 1024)
	// #nosec G103 -- Windows API interop requires unsafe.Pointer for syscall parameter passing.
	n, _, callErr := procGetFinalPathNameByHdlW.Call(
		uintptr(h),
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(len(buf)),
		0,
	)
	if n == 0 || int(n) >= len(buf) {
		return "", callErr
	}
	final := windows.UTF16ToString(buf[:n])
	final = strings.TrimPrefix(final, `\\?\`)
	return final, nil
}

// isPathUnderAllowedRoots checks if the given path is under any allowed root.
func isPathUnderAllowedRoots(path string) bool {
	pFold := strings.ToLower(strings.TrimRight(filepath.Clean(path), `\`))
	for _, root := range getAllowedRoots() {
		if root == "" {
			continue
		}
		rFold := strings.ToLower(strings.TrimRight(filepath.Clean(root), `\`))
		if rFold == "" {
			continue
		}
		if pFold == rFold || strings.HasPrefix(pFold, rFold+`\`) {
			return true
		}
	}
	return false
}

// utf16Valid checks if a string can be safely converted to UTF-16 by attempting the conversion.
func utf16Valid(s string) bool {
	_, err := windows.UTF16PtrFromString(s)
	return err == nil
}
