// SPDX-License-Identifier: AGPL-3.0-only
package remotedesktop

import (
	"bytes"
	"image"
	"image/color"
	"image/jpeg"
	"testing"
)

func TestTileDifferSendsOnlyChanged64x64JPEGTiles(t *testing.T) {
	t.Parallel()

	// 150x100 => 3 cols (64, 64, 22) x 2 rows (64, 36) = 6 tiles.
	img := image.NewRGBA(image.Rect(0, 0, 150, 100))
	for y := 0; y < 100; y++ {
		for x := 0; x < 150; x++ {
			img.SetRGBA(x, y, color.RGBA{R: 20, G: 40, B: 80, A: 255})
		}
	}

	differ := NewTileDiffer()

	// 1. First frame emits all 6 tiles as valid JPEG images.
	f1, err := differ.Diff(img)
	if err != nil {
		t.Fatalf("Diff frame 1: %v", err)
	}
	if f1.Width != 150 || f1.Height != 100 || len(f1.Tiles) != 6 {
		t.Fatalf("frame 1 = %dx%d with %d tiles, want 150x100 with 6 tiles", f1.Width, f1.Height, len(f1.Tiles))
	}
	for _, tile := range f1.Tiles {
		decoded, err := jpeg.Decode(bytes.NewReader(tile.JPEG))
		if err != nil {
			t.Fatalf("tile (%d,%d) invalid JPEG: %v", tile.X, tile.Y, err)
		}
		if decoded.Bounds().Dx() != int(tile.W) || decoded.Bounds().Dy() != int(tile.H) {
			t.Fatalf("tile (%d,%d) JPEG size %dx%d != declared %dx%d", tile.X, tile.Y, decoded.Bounds().Dx(), decoded.Bounds().Dy(), tile.W, tile.H)
		}
	}

	// 2. Identical second frame emits 0 tiles.
	f2, err := differ.Diff(img)
	if err != nil {
		t.Fatalf("Diff frame 2: %v", err)
	}
	if len(f2.Tiles) != 0 {
		t.Fatalf("identical frame emitted %d tiles, want 0", len(f2.Tiles))
	}

	// 3. Changing 1 pixel inside tile (col=2, row=1) => x=130, y=70 emits only that 1 tile (128, 64, 22x36).
	img.SetRGBA(130, 70, color.RGBA{R: 255, G: 0, B: 0, A: 255})
	f3, err := differ.Diff(img)
	if err != nil {
		t.Fatalf("Diff frame 3: %v", err)
	}
	if len(f3.Tiles) != 1 {
		t.Fatalf("single-tile edit emitted %d tiles, want 1", len(f3.Tiles))
	}
	got := f3.Tiles[0]
	if got.X != 128 || got.Y != 64 || got.W != 22 || got.H != 36 {
		t.Fatalf("changed tile rect = (%d,%d %dx%d), want (128,64 22x36)", got.X, got.Y, got.W, got.H)
	}
}
