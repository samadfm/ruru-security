// SPDX-License-Identifier: AGPL-3.0-only
//go:build !windows
// +build !windows

package shadow

// NewVSSBackend creates a stub VSS backend for non-Windows platforms.
func NewVSSBackend() VSSBackend {
	return &vssBackend{}
}

type vssBackend struct{}

func (v *vssBackend) CreateShadowCopy(volumePath string, maxStoragePct int) (string, error) {
	return "", ErrUnsupportedPlatform
}

func (v *vssBackend) ListShadowCopies(volumePath string) ([]ShadowCopyInfo, error) {
	return nil, ErrUnsupportedPlatform
}

func (v *vssBackend) DeleteShadowCopy(snapshotID string) error {
	return ErrUnsupportedPlatform
}

func (v *vssBackend) GetShadowCopyPath(snapshotID string) (string, error) {
	return "", ErrUnsupportedPlatform
}

func (v *vssBackend) SetSchedule(volumePath, scheduleCron string, maxStoragePct int) error {
	return ErrUnsupportedPlatform
}

func (v *vssBackend) RemoveSchedule(volumePath string) error {
	return ErrUnsupportedPlatform
}

func (v *vssBackend) QueryVolumeSupport(volumePath string) (bool, error) {
	return false, ErrUnsupportedPlatform
}
