// SPDX-License-Identifier: AGPL-3.0-only
// IPC client for desktop UI - communicates with Go backend via WebView2 bridge

import type { SystemStatus, ScanAck } from '$lib/types/ipc.js';

interface IpcResponse {
  id: number;
  ok: boolean;
  result?: unknown;
  error?: string;
}

// Strict allowlist of permitted IPC commands. Must match the Go backend allowlist.
const ALLOWED_COMMANDS = new Set<string>([
  'system.status',
  'defender.scan_quick',
  'defender.scan_full',
  'defender.scan_custom',
  'defender.update_signatures',
  'defender.scan_cancel',
  'score.get',
  'defender.status',
]);

let requestId = 0;
const pendingRequests = new Map<number, { resolve: (value: unknown) => void; reject: (reason: unknown) => void }>();

function sendToBackend(cmd: string, args?: Record<string, unknown>): Promise<unknown> {
  if (!ALLOWED_COMMANDS.has(cmd)) {
    return Promise.reject(new Error(`Command not allowed: ${cmd}`));
  }
  return new Promise((resolve, reject) => {
    const id = ++requestId;
    pendingRequests.set(id, { resolve, reject });

    if (typeof window !== 'undefined' && (window as any).ruruBackend) {
      (window as any).ruruBackend.postMessage(JSON.stringify({ id, cmd, args }));
    } else {
      pendingRequests.delete(id);
      reject(new Error('Backend bridge not available'));
    }

    setTimeout(() => {
      if (pendingRequests.has(id)) {
        pendingRequests.delete(id);
        reject(new Error('Request timeout'));
      }
    }, 30000);
  });
}

function handleResponse(response: IpcResponse) {
  const pending = pendingRequests.get(response.id);
  if (pending) {
    pendingRequests.delete(response.id);
    if (response.ok) {
      pending.resolve(response.result);
    } else {
      pending.reject(new Error(response.error || 'Unknown error'));
    }
  }
}

if (typeof window !== 'undefined') {
  (window as any).ruruHandleResponse = handleResponse;
}

// Maximum path length for Windows (MAX_PATH)
const MAX_PATH_LENGTH = 260;

function validateCustomScanPath(path: string): void {
  if (!path || path.length > MAX_PATH_LENGTH) {
    throw new Error('Invalid path: path is empty or exceeds maximum length');
  }
  // Basic sanitization: must be absolute Windows path without traversal
  if (!path.match(/^[A-Za-z]:\\/) || path.includes('..')) {
    throw new Error('Path must be an absolute Windows path without traversal sequences');
  }
}

export const ipc = {
  async getSystemStatus(): Promise<SystemStatus> {
    return sendToBackend('system.status') as Promise<SystemStatus>;
  },

  async triggerQuickScan(): Promise<ScanAck> {
    return sendToBackend('defender.scan_quick') as Promise<ScanAck>;
  },

  async triggerFullScan(): Promise<ScanAck> {
    return sendToBackend('defender.scan_full') as Promise<ScanAck>;
  },

  async triggerCustomScan(path: string): Promise<ScanAck> {
    validateCustomScanPath(path);
    return sendToBackend('defender.scan_custom', { path }) as Promise<ScanAck>;
  },

  async triggerSignatureUpdate(): Promise<ScanAck> {
    return sendToBackend('defender.update_signatures') as Promise<ScanAck>;
  },

  async cancelActiveScan(): Promise<ScanAck> {
    return sendToBackend('defender.scan_cancel') as Promise<ScanAck>;
  },

  async getPostureScore(): Promise<{ score: number; has_score: boolean }> {
    return sendToBackend('score.get') as Promise<{ score: number; has_score: boolean }>;
  },

  async getDefenderStatus(): Promise<{
    real_time: boolean;
    tamper_protected: boolean;
    signature_age_days: number;
    engine_version: string;
    signature_version: string;
  }> {
    return sendToBackend('defender.status') as Promise<{
      real_time: boolean;
      tamper_protected: boolean;
      signature_age_days: number;
      engine_version: string;
      signature_version: string;
    }>;
  },

  // Opens a native folder picker dialog via the WebView2 bridge.
  // Returns the selected folder path or null if cancelled.
  async pickFolder(): Promise<string | null> {
    if (typeof window === 'undefined' || !(window as any).ruruBackend) {
      throw new Error('Backend bridge not available');
    }
    return new Promise<string | null>((resolve, reject) => {
      const id = ++requestId;
      // Use type assertion for the resolve function since pendingRequests expects unknown
      pendingRequests.set(id, { resolve: resolve as (value: unknown) => void, reject });

      (window as any).ruruBackend.postMessage(JSON.stringify({ id, cmd: 'ui.pick_folder', args: {} }));

      setTimeout(() => {
        if (pendingRequests.has(id)) {
          pendingRequests.delete(id);
          reject(new Error('Folder picker timeout'));
        }
      }, 60000);
    });
  }
};
