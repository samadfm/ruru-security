// SPDX-License-Identifier: AGPL-3.0-only
package guard

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/ruru-security/ruru/internal/res"
)

// Sentinel errors for verified process termination.
var (
	ErrProtectedProcess        = errors.New("refused to terminate protected system or agent process")
	ErrProcessIdentityMismatch = errors.New("process GUID mismatch (PID may have been reused)")
	ErrProcessImageMismatch    = errors.New("process image SHA-256 mismatch")
	ErrInvalidKillRequest      = errors.New("kill request requires host_id, pid > 4, process_guid and 64-char image_sha256")
)

var reHexSHA256 = regexp.MustCompile(`^[0-9a-f]{64}$`)

// protectedProcessNames lists critical Windows and Ruru processes that the
// agent must never terminate.
var protectedProcessNames = map[string]bool{
	"system":                 true,
	"smss.exe":               true,
	"csrss.exe":              true,
	"wininit.exe":            true,
	"services.exe":           true,
	"lsass.exe":              true,
	"winlogon.exe":           true,
	"ruru-agent.exe":         true,
	"ruru-agent-updater.exe": true,
}

// KillRequest specifies the exact process identity required by ADR-029 before
// calling TerminateProcess: PID + ProcessGUID (exact start time) + image SHA-256.
type KillRequest struct {
	HostID              string `json:"host_id"`
	PID                 uint32 `json:"pid"`
	ProcessGUID         string `json:"process_guid"`
	ExpectedImageSHA256 string `json:"expected_image_sha256"`
}

// KillResult records the verified identity of a terminated process.
type KillResult struct {
	PID         uint32    `json:"pid"`
	ProcessGUID string    `json:"process_guid"`
	ImagePath   string    `json:"image_path"`
	ImageSHA256 string    `json:"image_sha256"`
	Terminated  bool      `json:"terminated"`
	Timestamp   time.Time `json:"timestamp"`
}

// ProcessHandle abstracts a single open OS process handle so start time,
// executable path, and TerminateProcess operate on the exact same process
// without any PID reuse race window.
type ProcessHandle interface {
	StartTime() (time.Time, error)
	ImagePath() (string, error)
	Terminate() error
	Close() error
}

// ProcessOpener opens an OS process handle by PID and hashes its image safely.
type ProcessOpener interface {
	OpenProcess(pid uint32) (ProcessHandle, error)
	HashFileNoReparse(path string) (string, error)
}

// Killer terminates processes only after verifying PID + ProcessGUID + image SHA-256.
type Killer struct {
	opener  ProcessOpener
	selfPID uint32
	now     func() time.Time
}

// NewKiller creates a Killer backed by opener (defaults to native Windows APIs).
func NewKiller(opener ProcessOpener) *Killer {
	if opener == nil {
		opener = NewOSProcessOpener()
	}
	pid := os.Getpid()
	var selfPID uint32
	if pid > 0 && pid <= math.MaxUint32 {
		selfPID = uint32(pid)
	}
	return &Killer{
		opener:  opener,
		selfPID: selfPID,
		now:     time.Now,
	}
}

// Kill validates req, opens a single handle to req.PID, verifies start time
// (via res.ProcessGUID), verifies executable SHA-256, checks protected images,
// and only then terminates the process.
func (k *Killer) Kill(req KillRequest) (KillResult, error) {
	expectedHash := strings.ToLower(strings.TrimSpace(req.ExpectedImageSHA256))
	if strings.TrimSpace(req.HostID) == "" || req.PID <= 4 || strings.TrimSpace(req.ProcessGUID) == "" || !reHexSHA256.MatchString(expectedHash) {
		return KillResult{}, ErrInvalidKillRequest
	}
	if req.PID == k.selfPID {
		return KillResult{}, fmt.Errorf("%w: pid %d is ruru-agent itself", ErrProtectedProcess, req.PID)
	}

	h, err := k.opener.OpenProcess(req.PID)
	if err != nil {
		return KillResult{}, fmt.Errorf("open pid %d: %w", req.PID, err)
	}
	defer func() { _ = h.Close() }()

	startTime, err := h.StartTime()
	if err != nil {
		return KillResult{}, fmt.Errorf("read start time for pid %d: %w", req.PID, err)
	}
	actualGUID := res.ProcessGUID(req.HostID, int(req.PID), startTime)
	if !strings.EqualFold(actualGUID, strings.TrimSpace(req.ProcessGUID)) {
		return KillResult{}, fmt.Errorf("%w: got %s, expected %s", ErrProcessIdentityMismatch, actualGUID, req.ProcessGUID)
	}

	imgPath, err := h.ImagePath()
	if err != nil {
		return KillResult{}, fmt.Errorf("read image path for pid %d: %w", req.PID, err)
	}
	baseName := strings.ToLower(filepath.Base(imgPath))
	if protectedProcessNames[baseName] {
		return KillResult{}, fmt.Errorf("%w: %s", ErrProtectedProcess, baseName)
	}

	actualHash, err := k.opener.HashFileNoReparse(imgPath)
	if err != nil {
		return KillResult{}, fmt.Errorf("hash image %s: %w", imgPath, err)
	}
	if !strings.EqualFold(actualHash, expectedHash) {
		return KillResult{}, fmt.Errorf("%w: got %s, expected %s", ErrProcessImageMismatch, actualHash, expectedHash)
	}

	if err := h.Terminate(); err != nil {
		return KillResult{}, fmt.Errorf("terminate pid %d: %w", req.PID, err)
	}

	return KillResult{
		PID:         req.PID,
		ProcessGUID: actualGUID,
		ImagePath:   imgPath,
		ImageSHA256: strings.ToLower(actualHash),
		Terminated:  true,
		Timestamp:   k.now().UTC(),
	}, nil
}

func hashReaderSHA256(r io.Reader) (string, int64, error) {
	h := sha256.New()
	n, err := io.Copy(h, r)
	if err != nil {
		return "", n, err
	}
	return hex.EncodeToString(h.Sum(nil)), n, nil
}
