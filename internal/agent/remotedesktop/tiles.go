// SPDX-License-Identifier: AGPL-3.0-only
package remotedesktop

import (
	"bytes"
	"errors"
	"image"
	"image/jpeg"
)

const (
	// TileSize is the square tile dimension in pixels (64x64).
	TileSize = 64
	// JPEGQuality is the JPEG encoding quality used for changed tiles.
	JPEGQuality = 60
	// MaxCaptureFPS caps screen capture and frame transmission rate.
	MaxCaptureFPS = 10
)

// TileDiffer splits RGBA frames into 64x64 tiles and encodes only tiles whose
// pixels changed since the previous frame as JPEG (quality 60).
type TileDiffer struct {
	width   int
	height  int
	cols    int
	rows    int
	prev    []uint64
	hasPrev bool
}

// NewTileDiffer creates a fresh TileDiffer.
func NewTileDiffer() *TileDiffer {
	return &TileDiffer{}
}

// Reset clears the previous tile hashes so the next Diff sends a full keyframe.
func (d *TileDiffer) Reset() {
	d.hasPrev = false
	d.prev = nil
	d.width = 0
	d.height = 0
	d.cols = 0
	d.rows = 0
}

// Diff compares img against the previous frame and returns a FrameMessage
// containing only changed 64x64 tiles encoded as JPEG (quality 60).
func (d *TileDiffer) Diff(img *image.RGBA) (FrameMessage, error) {
	if img == nil {
		return FrameMessage{}, errors.New("remotedesktop: nil frame image")
	}
	b := img.Bounds()
	w := b.Dx()
	h := b.Dy()
	if w <= 0 || h <= 0 || w > MaxScreenDim || h > MaxScreenDim {
		return FrameMessage{}, ErrInvalidMessage
	}

	cols := (w + TileSize - 1) / TileSize
	rows := (h + TileSize - 1) / TileSize
	total := cols * rows
	if total > MaxTilesPerFrame {
		return FrameMessage{}, ErrInvalidMessage
	}

	if !d.hasPrev || d.width != w || d.height != h || len(d.prev) != total {
		d.width = w
		d.height = h
		d.cols = cols
		d.rows = rows
		d.prev = make([]uint64, total)
		d.hasPrev = false
	}

	var tiles []Tile
	var encBuf bytes.Buffer
	opts := &jpeg.Options{Quality: JPEGQuality}

	for row := 0; row < rows; row++ {
		ty := row * TileSize
		th := TileSize
		if ty+th > h {
			th = h - ty
		}
		for col := 0; col < cols; col++ {
			tx := col * TileSize
			tw := TileSize
			if tx+tw > w {
				tw = w - tx
			}
			idx := row*cols + col
			hash := hashTileRGBA(img, b.Min.X+tx, b.Min.Y+ty, tw, th)
			if d.hasPrev && d.prev[idx] == hash {
				continue
			}
			d.prev[idx] = hash

			sub := img.SubImage(image.Rect(b.Min.X+tx, b.Min.Y+ty, b.Min.X+tx+tw, b.Min.Y+ty+th))
			encBuf.Reset()
			if err := jpeg.Encode(&encBuf, sub, opts); err != nil {
				return FrameMessage{}, err
			}
			jpegCopy := make([]byte, encBuf.Len())
			copy(jpegCopy, encBuf.Bytes())
			tiles = append(tiles, Tile{
				X:    uint16(tx), // #nosec G115 -- tile origin is bounded by the screen size, below 65535.
				Y:    uint16(ty), // #nosec G115 -- tile origin is bounded by the screen size, below 65535.
				W:    uint16(tw), // #nosec G115 -- tile width is at most 64.
				H:    uint16(th), // #nosec G115 -- tile height is at most 64.
				JPEG: jpegCopy,
			})
		}
	}
	d.hasPrev = true

	return FrameMessage{
		Width:  uint16(w),
		Height: uint16(h),
		Tiles:  tiles,
	}, nil
}

// hashTileRGBA computes a fast FNV-1a 64-bit hash over the tile's RGBA pixels.
func hashTileRGBA(img *image.RGBA, x0, y0, w, h int) uint64 {
	const (
		offset64 uint64 = 14695981039346656037
		prime64  uint64 = 1099511628211
	)
	hash := offset64
	rowBytes := w * 4
	for y := 0; y < h; y++ {
		off := img.PixOffset(x0, y0+y)
		row := img.Pix[off : off+rowBytes]
		for _, v := range row {
			hash ^= uint64(v)
			hash *= prime64
		}
	}
	return hash
}
