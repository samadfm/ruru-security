//go:build windows

// SPDX-License-Identifier: AGPL-3.0-only
package remotedesktop

import (
	"errors"
	"image"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	modUser32               = windows.NewLazySystemDLL("user32.dll")
	modGdi32                = windows.NewLazySystemDLL("gdi32.dll")
	procGetSystemMetrics    = modUser32.NewProc("GetSystemMetrics")
	procGetDC               = modUser32.NewProc("GetDC")
	procReleaseDC           = modUser32.NewProc("ReleaseDC")
	procCreateCompatibleDC  = modGdi32.NewProc("CreateCompatibleDC")
	procDeleteDC            = modGdi32.NewProc("DeleteDC")
	procCreateCompatibleBmp = modGdi32.NewProc("CreateCompatibleBitmap")
	procSelectObject        = modGdi32.NewProc("SelectObject")
	procDeleteObject        = modGdi32.NewProc("DeleteObject")
	procBitBlt              = modGdi32.NewProc("BitBlt")
	procGetDIBits           = modGdi32.NewProc("GetDIBits")
)

const (
	smCXScreen   = 0
	smCYScreen   = 1
	srcCopy      = 0x00CC0020
	dibRGBColors = 0
	biRGB        = 0
)

type bitmapInfoHeader struct {
	BiSize          uint32
	BiWidth         int32
	BiHeight        int32
	BiPlanes        uint16
	BiBitCount      uint16
	BiCompression   uint32
	BiSizeImage     uint32
	BiXPelsPerMeter int32
	BiYPelsPerMeter int32
	BiClrUsed       uint32
	BiClrImportant  uint32
}

type bitmapInfo struct {
	BmiHeader bitmapInfoHeader
	BmiColors [1]uint32
}

// Capturer grabs a full-screen RGBA frame from the local desktop.
type Capturer interface {
	Capture() (*image.RGBA, error)
}

type gdiCapturer struct{}

// NewOSCapturer returns the Windows GDI BitBlt screen capturer.
func NewOSCapturer() Capturer {
	return gdiCapturer{}
}

// Capture grabs the primary Windows desktop using GDI BitBlt into an RGBA image.
func (gdiCapturer) Capture() (*image.RGBA, error) {
	wRaw, _, _ := procGetSystemMetrics.Call(smCXScreen)
	hRaw, _, _ := procGetSystemMetrics.Call(smCYScreen)
	w := int(wRaw)
	h := int(hRaw)
	if w <= 0 || h <= 0 || w > MaxScreenDim || h > MaxScreenDim {
		return nil, errors.New("remotedesktop: invalid desktop screen dimensions")
	}

	hdcScreen, _, _ := procGetDC.Call(0)
	if hdcScreen == 0 {
		return nil, errors.New("remotedesktop: GetDC failed")
	}
	defer func() { _, _, _ = procReleaseDC.Call(0, hdcScreen) }()

	hdcMem, _, _ := procCreateCompatibleDC.Call(hdcScreen)
	if hdcMem == 0 {
		return nil, errors.New("remotedesktop: CreateCompatibleDC failed")
	}
	defer func() { _, _, _ = procDeleteDC.Call(hdcMem) }()

	hBitmap, _, _ := procCreateCompatibleBmp.Call(hdcScreen, uintptr(w), uintptr(h))
	if hBitmap == 0 {
		return nil, errors.New("remotedesktop: CreateCompatibleBitmap failed")
	}
	defer func() { _, _, _ = procDeleteObject.Call(hBitmap) }()

	oldObj, _, _ := procSelectObject.Call(hdcMem, hBitmap)
	defer func() { _, _, _ = procSelectObject.Call(hdcMem, oldObj) }()

	ok, _, _ := procBitBlt.Call(
		hdcMem, 0, 0, uintptr(w), uintptr(h),
		hdcScreen, 0, 0, srcCopy,
	)
	if ok == 0 {
		return nil, errors.New("remotedesktop: BitBlt failed")
	}

	var bi bitmapInfo
	bi.BmiHeader = bitmapInfoHeader{
		BiSize:        uint32(unsafe.Sizeof(bitmapInfoHeader{})),
		BiWidth:       int32(w),
		BiHeight:      -int32(h), // negative height requests a top-down DIB
		BiPlanes:      1,
		BiBitCount:    32,
		BiCompression: biRGB,
	}

	img := image.NewRGBA(image.Rect(0, 0, w, h))
	// #nosec G103 -- passing Go-owned pixel buffer and BITMAPINFO to GetDIBits
	lines, _, _ := procGetDIBits.Call(
		hdcMem,
		hBitmap,
		0,
		uintptr(h),
		uintptr(unsafe.Pointer(&img.Pix[0])),
		uintptr(unsafe.Pointer(&bi)),
		dibRGBColors,
	)
	if lines == 0 {
		return nil, errors.New("remotedesktop: GetDIBits failed")
	}

	// GDI 32-bit BI_RGB outputs BGRA; swizzle to RGBA in place.
	pix := img.Pix
	for i := 0; i < len(pix); i += 4 {
		pix[i], pix[i+2] = pix[i+2], pix[i]
		pix[i+3] = 0xFF
	}
	return img, nil
}
