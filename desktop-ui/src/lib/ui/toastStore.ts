// SPDX-License-Identifier: AGPL-3.0-only
// Simple toast store for desktop UI

import { writable } from 'svelte/store';

export interface Toast {
  id: number;
  message: string;
  tone: 'info' | 'good' | 'warning' | 'critical';
}

let nextId = 0;

function createToastStore() {
  const { subscribe, update } = writable<Toast[]>([]);

  function add(message: string, tone: Toast['tone'] = 'info'): void {
    const id = ++nextId;
    update((toasts) => [...toasts, { id, message, tone }]);
    // Auto-dismiss after 5 seconds
    setTimeout(() => {
      update((toasts) => toasts.filter((t) => t.id !== id));
    }, 5000);
  }

  function dismiss(id: number): void {
    update((toasts) => toasts.filter((t) => t.id !== id));
  }

  return { subscribe, add, dismiss };
}

export const currentToasts = createToastStore();

export function showToast(message: string, tone?: Toast['tone']): void {
  currentToasts.add(message, tone);
}

export function dismissToast(id: number): void {
  currentToasts.dismiss(id);
}
