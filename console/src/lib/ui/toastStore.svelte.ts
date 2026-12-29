// SPDX-License-Identifier: AGPL-3.0-only
type ToastTone = 'info' | 'good' | 'warning' | 'critical';

interface Toast {
  id: string;
  tone: ToastTone;
  message: string;
}

let toasts = $state<Toast[]>([]);

function generateId(): string {
  return Math.random().toString(36).slice(2, 10);
}

export function currentToasts() {
  return toasts;
}

export function showToast(message: string, tone: ToastTone = 'info'): string {
  const id = generateId();
  toasts = [...toasts, { id, tone, message }];
  window.setTimeout(() => dismissToast(id), 6000);
  return id;
}

export function dismissToast(id: string): void {
  toasts = toasts.filter((t) => t.id !== id);
}

export function dismissAllToasts(): void {
  toasts = [];
}