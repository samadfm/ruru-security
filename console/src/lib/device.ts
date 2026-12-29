// SPDX-License-Identifier: AGPL-3.0-only
import type { ApiDevice } from './api';

export function isLinux(device: Pick<ApiDevice, 'os_name'>): boolean {
  return device.os_name.toLowerCase().includes('linux');
}
