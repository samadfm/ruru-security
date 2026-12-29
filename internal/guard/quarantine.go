// SPDX-License-Identifier: AGPL-3.0-only
package guard

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

const (
	// MaxQuarantineFileBytes caps single file quarantine at 256 MiB.
	MaxQuarantineFileBytes int64 = 256 << 20
	// quarantineXORMask neuters PE/script headers inside the quarantine vault
	// so quarantined binaries cannot accidentally execute or trigger Defender.
	quarantineXORMask byte = 0xA5
)

// Sentinel errors for quarantine and restore operations.
var (
	ErrReparsePointRefused   = errors.New("refused to follow symlink or reparse point")
	ErrInvalidQuarantinePath = errors.New("invalid file path for quarantine")
	ErrInvalidQuarantineID   = errors.New("invalid quarantine id")
	ErrQuarantineIntegrity   = errors.New("quarantined file SHA-256 mismatch on restore")
	ErrRestoreTargetExists   = errors.New("refused to overwrite existing file during restore")
)

var reQuarantineID = regexp.MustCompile(`^[a-f0-9]{32}$`)

// QuarantineRecord stores immutable metadata for a quarantined file so it can
// be audited and cleanly restored (undo).
type QuarantineRecord struct {
	ID            string    `json:"id"`
	OriginalPath  string    `json:"original_path"`
	SHA256        string    `json:"sha256"`
	SizeBytes     int64     `json:"size_bytes"`
	QuarantinedAt time.Time `json:"quarantined_at"`
	Restored      bool      `json:"restored"`
	RestoredAt    time.Time `json:"restored_at,omitempty"`
}

// QuarantineVault manages single-handle non-reparse file quarantine and restore.
type QuarantineVault struct {
	Dir              string
	EnforceSystemACL bool
	Now              func() time.Time
}

// NewQuarantineVault initializes a QuarantineVault rooted at dir.
func NewQuarantineVault(dir string, enforceSystemACL bool) *QuarantineVault {
	return &QuarantineVault{
		Dir:              filepath.Clean(dir),
		EnforceSystemACL: enforceSystemACL,
		Now:              time.Now,
	}
}

// Quarantine opens srcPath ONCE without following symlinks/reparse points,
// hashes and neuters its bytes into the quarantine vault, fsyncs metadata, and
// removes the original file only after the vault copy is durable.
func (q *QuarantineVault) Quarantine(srcPath string) (QuarantineRecord, error) {
	cleanSrc := filepath.Clean(strings.TrimSpace(srcPath))
	if !filepath.IsAbs(cleanSrc) {
		return QuarantineRecord{}, fmt.Errorf("%w: path must be absolute", ErrInvalidQuarantinePath)
	}
	if err := ensureQuarantineDirSystemACL(q.Dir, q.EnforceSystemACL); err != nil {
		return QuarantineRecord{}, fmt.Errorf("prepare quarantine vault: %w", err)
	}

	// Open ONCE without following symlinks / reparse points (prevents swap TOCTOU).
	srcFile, err := openFileNoReparse(cleanSrc)
	if err != nil {
		return QuarantineRecord{}, err
	}

	id, err := newQuarantineID()
	if err != nil {
		_ = srcFile.Close()
		return QuarantineRecord{}, err
	}

	root, err := os.OpenRoot(q.Dir)
	if err != nil {
		_ = srcFile.Close()
		return QuarantineRecord{}, fmt.Errorf("open quarantine root: %w", err)
	}
	defer func() { _ = root.Close() }()

	binName := id + ".bin"
	dstFile, err := root.OpenFile(binName, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		_ = srcFile.Close()
		return QuarantineRecord{}, fmt.Errorf("create quarantine payload: %w", err)
	}

	hasher := sha256.New()
	written, copyErr := copyAndNeuter(dstFile, io.TeeReader(io.LimitReader(srcFile, MaxQuarantineFileBytes+1), hasher))
	syncErr := dstFile.Sync()
	closeDstErr := dstFile.Close()
	_ = srcFile.Close()

	if copyErr != nil || syncErr != nil || closeDstErr != nil || written > MaxQuarantineFileBytes {
		_ = root.Remove(binName)
		if written > MaxQuarantineFileBytes {
			return QuarantineRecord{}, fmt.Errorf("%w: exceeds %d bytes", ErrInvalidQuarantinePath, MaxQuarantineFileBytes)
		}
		if copyErr != nil {
			return QuarantineRecord{}, copyErr
		}
		if syncErr != nil {
			return QuarantineRecord{}, syncErr
		}
		return QuarantineRecord{}, closeDstErr
	}

	nowFn := q.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	rec := QuarantineRecord{
		ID:            id,
		OriginalPath:  cleanSrc,
		SHA256:        hex.EncodeToString(hasher.Sum(nil)),
		SizeBytes:     written,
		QuarantinedAt: nowFn().UTC(),
	}

	if err := writeMetaFile(root, id+".meta.json", rec); err != nil {
		_ = root.Remove(binName)
		return QuarantineRecord{}, err
	}

	if err := os.Remove(cleanSrc); err != nil {
		return rec, fmt.Errorf("quarantined copy saved (id=%s) but failed to remove original: %w", id, err)
	}
	return rec, nil
}

// Restore verifies the quarantined payload's SHA-256 integrity, restores the
// original bytes back to OriginalPath (refusing to overwrite an existing file),
// and marks the record as restored.
func (q *QuarantineVault) Restore(id string) (QuarantineRecord, error) {
	if !reQuarantineID.MatchString(id) {
		return QuarantineRecord{}, ErrInvalidQuarantineID
	}

	root, err := os.OpenRoot(q.Dir)
	if err != nil {
		return QuarantineRecord{}, err
	}
	defer func() { _ = root.Close() }()

	metaName := id + ".meta.json"
	metaBytes, err := root.ReadFile(metaName)
	if err != nil {
		return QuarantineRecord{}, fmt.Errorf("read quarantine metadata: %w", err)
	}
	var rec QuarantineRecord
	if err := json.Unmarshal(metaBytes, &rec); err != nil {
		return QuarantineRecord{}, fmt.Errorf("decode quarantine metadata: %w", err)
	}

	binName := id + ".bin"
	srcFile, err := root.Open(binName)
	if err != nil {
		return QuarantineRecord{}, fmt.Errorf("open quarantine payload: %w", err)
	}
	defer func() { _ = srcFile.Close() }()

	targetDir := filepath.Dir(rec.OriginalPath)
	targetBase := filepath.Base(rec.OriginalPath)
	targetRoot, err := os.OpenRoot(targetDir)
	if err != nil {
		return QuarantineRecord{}, fmt.Errorf("open restore parent %s: %w", targetDir, err)
	}
	defer func() { _ = targetRoot.Close() }()

	// Refuse to overwrite an existing file at the restore destination.
	dstFile, err := targetRoot.OpenFile(targetBase, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			return QuarantineRecord{}, fmt.Errorf("%w: %s", ErrRestoreTargetExists, rec.OriginalPath)
		}
		return QuarantineRecord{}, err
	}

	hasher := sha256.New()
	_, copyErr := copyAndNeuter(io.MultiWriter(dstFile, hasher), srcFile)
	syncErr := dstFile.Sync()
	closeErr := dstFile.Close()
	if copyErr != nil || syncErr != nil || closeErr != nil {
		_ = targetRoot.Remove(targetBase)
		if copyErr != nil {
			return QuarantineRecord{}, copyErr
		}
		if syncErr != nil {
			return QuarantineRecord{}, syncErr
		}
		return QuarantineRecord{}, closeErr
	}

	restoredHash := hex.EncodeToString(hasher.Sum(nil))
	if !strings.EqualFold(restoredHash, rec.SHA256) {
		_ = targetRoot.Remove(targetBase)
		return QuarantineRecord{}, fmt.Errorf("%w: got %s, expected %s", ErrQuarantineIntegrity, restoredHash, rec.SHA256)
	}

	nowFn := q.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	rec.Restored = true
	rec.RestoredAt = nowFn().UTC()
	_ = writeMetaFile(root, metaName, rec)
	return rec, nil
}

func copyAndNeuter(dst io.Writer, src io.Reader) (int64, error) {
	buf := make([]byte, 32*1024)
	var total int64
	for {
		n, rErr := src.Read(buf)
		if n > 0 {
			for i := 0; i < n; i++ {
				buf[i] ^= quarantineXORMask
			}
			nw, wErr := dst.Write(buf[:n])
			total += int64(nw)
			if wErr != nil {
				return total, wErr
			}
		}
		if errors.Is(rErr, io.EOF) {
			return total, nil
		}
		if rErr != nil {
			return total, rErr
		}
	}
}

func writeMetaFile(root *os.Root, name string, rec QuarantineRecord) error {
	b, err := json.MarshalIndent(rec, "", "  ")
	if err != nil {
		return err
	}
	f, err := root.OpenFile(name, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(b); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}

func newQuarantineID() (string, error) {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(raw[:]), nil
}
