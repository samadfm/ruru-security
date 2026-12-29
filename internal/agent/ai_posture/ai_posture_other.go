//go:build !windows

// SPDX-License-Identifier: AGPL-3.0-only

package ai_posture

// NewDetector returns a detector that reports no AI runtimes or listeners on
// non-Windows platforms. The Ollama/LM Studio/llama-server collectors are
// Windows-only; other platforms contribute no AI posture telemetry.
func NewDetector() *Detector {
	return &Detector{
		ListProcesses: func() ([]Process, error) { return nil, nil },
		InstallPaths:  func() ([]string, error) { return nil, nil },
		ListListeners: func() ([]TCPListener, error) { return nil, nil },
	}
}
