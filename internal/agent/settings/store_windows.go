//go:build windows

// SPDX-License-Identifier: AGPL-3.0-only
package settings

import (
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
	"unicode/utf16"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

const (
	regOptionOpenLink = 0x00000008
	regTypeLink       = 6
)

// WindowsRegStore performs safe, native HKLM Windows Registry reads and writes
// without ever shelling out to reg.exe or PowerShell and without following
// registry symbolic links (ADR-029).
type WindowsRegStore struct{}

// NewOSRegStore returns the native Windows registry store.
func NewOSRegStore() RegStore {
	return WindowsRegStore{}
}

// rejectSymlinkPath walks every ancestor component of path under HKLM with
// REG_OPTION_OPEN_LINK to confirm no key in the chain is a registry symlink.
func rejectSymlinkPath(path string) error {
	parts := strings.Split(strings.Trim(path, `\`), `\`)
	cur := ""
	for _, part := range parts {
		if part == "" {
			continue
		}
		if cur == "" {
			cur = part
		} else {
			cur = cur + `\` + part
		}
		pathPtr, err := windows.UTF16PtrFromString(cur)
		if err != nil {
			return err
		}
		var h windows.Handle
		err = windows.RegOpenKeyEx(
			windows.HKEY_LOCAL_MACHINE,
			pathPtr,
			regOptionOpenLink,
			windows.KEY_QUERY_VALUE|windows.KEY_WOW64_64KEY,
			&h,
		)
		if err != nil {
			if errors.Is(err, windows.ERROR_FILE_NOT_FOUND) || errors.Is(err, windows.ERROR_PATH_NOT_FOUND) {
				// Non-existent suffix cannot be an existing symlink.
				return nil
			}
			continue
		}
		linkName, _ := windows.UTF16PtrFromString("SymbolicLinkValue")
		var typ uint32
		var n uint32
		qErr := windows.RegQueryValueEx(h, linkName, nil, &typ, nil, &n)
		_ = windows.RegCloseKey(h)
		if qErr == nil && typ == regTypeLink {
			return fmt.Errorf("%w: HKLM\\%s", ErrRegistrySymlink, cur)
		}
	}
	return nil
}

// ReadDWORD reads a 32-bit DWORD value from HKLM\path\name.
func (WindowsRegStore) ReadDWORD(path, name string) (uint32, bool, error) {
	if err := rejectSymlinkPath(path); err != nil {
		return 0, false, err
	}
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, path, registry.QUERY_VALUE|registry.WOW64_64KEY)
	if err != nil {
		if errors.Is(err, registry.ErrNotExist) {
			return 0, false, nil
		}
		return 0, false, err
	}
	defer func() { _ = k.Close() }()

	v, _, err := k.GetIntegerValue(name)
	if err != nil {
		if errors.Is(err, registry.ErrNotExist) {
			return 0, false, nil
		}
		return 0, false, err
	}
	if v > 0xFFFFFFFF {
		return 0, false, fmt.Errorf("registry value %s\\%s exceeds uint32", path, name)
	}
	return uint32(v), true, nil
}

// WriteDWORD creates HKLM\path if needed (after symlink check) and writes a REG_DWORD.
func (WindowsRegStore) WriteDWORD(path, name string, value uint32) error {
	if err := rejectSymlinkPath(path); err != nil {
		return err
	}
	k, _, err := registry.CreateKey(registry.LOCAL_MACHINE, path, registry.SET_VALUE|registry.WOW64_64KEY)
	if err != nil {
		return err
	}
	defer func() { _ = k.Close() }()

	var buf [4]byte
	binary.LittleEndian.PutUint32(buf[:], value)
	return k.SetDWordValue(name, binary.LittleEndian.Uint32(buf[:]))
}

// WriteString creates HKLM\path if needed (after symlink check) and writes a REG_SZ.
func (WindowsRegStore) WriteString(path, name, value string) error {
	if err := rejectSymlinkPath(path); err != nil {
		return err
	}
	k, _, err := registry.CreateKey(registry.LOCAL_MACHINE, path, registry.SET_VALUE|registry.WOW64_64KEY)
	if err != nil {
		return err
	}
	defer func() { _ = k.Close() }()

	_ = utf16.Encode([]rune(value)) // ensure valid UTF-16 conversion
	return k.SetStringValue(name, value)
}

// DeleteValue removes a single value from HKLM\path (ignoring missing values).
func (WindowsRegStore) DeleteValue(path, name string) error {
	if err := rejectSymlinkPath(path); err != nil {
		return err
	}
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, path, registry.SET_VALUE|registry.WOW64_64KEY)
	if err != nil {
		if errors.Is(err, registry.ErrNotExist) {
			return nil
		}
		return err
	}
	defer func() { _ = k.Close() }()

	if err := k.DeleteValue(name); err != nil && !errors.Is(err, registry.ErrNotExist) {
		return err
	}
	return nil
}

// ReadString reads a REG_SZ value from HKLM\path\name.
func (WindowsRegStore) ReadString(path, name string) (string, bool, error) {
	if err := rejectSymlinkPath(path); err != nil {
		return "", false, err
	}
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, path, registry.QUERY_VALUE|registry.WOW64_64KEY)
	if err != nil {
		if errors.Is(err, registry.ErrNotExist) {
			return "", false, nil
		}
		return "", false, err
	}
	defer func() { _ = k.Close() }()

	v, _, err := k.GetStringValue(name)
	if err != nil {
		if errors.Is(err, registry.ErrNotExist) {
			return "", false, nil
		}
		return "", false, err
	}
	return v, true, nil
}

// ReadStrings reads all string values (REG_SZ) from HKLM\path and returns them as a slice.
// The order of returned strings is not guaranteed.
func (WindowsRegStore) ReadStrings(path string) ([]string, error) {
	if err := rejectSymlinkPath(path); err != nil {
		return nil, err
	}
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, path, registry.QUERY_VALUE|registry.WOW64_64KEY)
	if err != nil {
		if errors.Is(err, registry.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	defer func() { _ = k.Close() }()

	names, err := k.ReadValueNames(-1)
	if err != nil {
		return nil, err
	}

	var values []string
	for _, name := range names {
		v, _, err := k.GetStringValue(name)
		if err == nil {
			values = append(values, v)
		}
	}
	return values, nil
}
