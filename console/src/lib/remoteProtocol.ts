// SPDX-License-Identifier: AGPL-3.0-only

export const MSG_FRAME = 0x01;
export const MSG_MOUSE_MOVE = 0x02;
export const MSG_MOUSE_BUTTON = 0x03;
export const MSG_MOUSE_WHEEL = 0x04;
export const MSG_KEY_EVENT = 0x05;
export const MSG_SESSION_STATUS = 0x06;

export const STATUS_AWAITING_CONSENT = 1;
export const STATUS_ACCEPTED = 2;
export const STATUS_DENIED = 3;
export const STATUS_ENDED = 4;
export const STATUS_NO_USER_SESSION = 5;
export const STATUS_TRAY_UNAVAILABLE = 6;

export interface DecodedTile {
  x: number;
  y: number;
  w: number;
  h: number;
  jpeg: Uint8Array;
}

export interface DecodedFrame {
  width: number;
  height: number;
  tiles: DecodedTile[];
}

export function decodeRemoteFrame(buf: ArrayBuffer): DecodedFrame | null {
  const view = new DataView(buf);
  if (view.byteLength < 7 || view.getUint8(0) !== MSG_FRAME) {
    return null;
  }
  const width = view.getUint16(1, false);
  const height = view.getUint16(3, false);
  const count = view.getUint16(5, false);
  if (width === 0 || height === 0 || count > 4096) {
    return null;
  }
  const bytes = new Uint8Array(buf);
  const tiles: DecodedTile[] = [];
  let off = 7;
  for (let i = 0; i < count; i += 1) {
    if (off + 12 > view.byteLength) {
      return null;
    }
    const x = view.getUint16(off, false);
    const y = view.getUint16(off + 2, false);
    const w = view.getUint16(off + 4, false);
    const h = view.getUint16(off + 6, false);
    const jlen = view.getUint32(off + 8, false);
    off += 12;
    if (off + jlen > view.byteLength) {
      return null;
    }
    tiles.push({ x, y, w, h, jpeg: bytes.slice(off, off + jlen) });
    off += jlen;
  }
  return { width, height, tiles };
}

export function decodeRemoteStatus(buf: ArrayBuffer): number | null {
  const view = new DataView(buf);
  if (view.byteLength !== 2 || view.getUint8(0) !== MSG_SESSION_STATUS) {
    return null;
  }
  return view.getUint8(1);
}

export function encodeMouseMove(x: number, y: number): Uint8Array<ArrayBuffer> {
  const buf = new ArrayBuffer(5);
  const view = new DataView(buf);
  view.setUint8(0, MSG_MOUSE_MOVE);
  view.setUint16(1, clampUint16(x), false);
  view.setUint16(3, clampUint16(y), false);
  return new Uint8Array(buf);
}

export function encodeMouseButton(button: number, down: boolean, x: number, y: number): Uint8Array<ArrayBuffer> {
  const buf = new ArrayBuffer(7);
  const view = new DataView(buf);
  view.setUint8(0, MSG_MOUSE_BUTTON);
  view.setUint8(1, button >= 0 && button <= 2 ? button : 0);
  view.setUint8(2, down ? 1 : 0);
  view.setUint16(3, clampUint16(x), false);
  view.setUint16(5, clampUint16(y), false);
  return new Uint8Array(buf);
}

export function encodeMouseWheel(deltaX: number, deltaY: number): Uint8Array<ArrayBuffer> {
  const buf = new ArrayBuffer(5);
  const view = new DataView(buf);
  view.setUint8(0, MSG_MOUSE_WHEEL);
  view.setInt16(1, clampInt16(deltaX), false);
  view.setInt16(3, clampInt16(deltaY), false);
  return new Uint8Array(buf);
}

export function encodeKeyEvent(vkCode: number, down: boolean): Uint8Array<ArrayBuffer> {
  const buf = new ArrayBuffer(4);
  const view = new DataView(buf);
  view.setUint8(0, MSG_KEY_EVENT);
  view.setUint16(1, clampUint16(vkCode), false);
  view.setUint8(3, down ? 1 : 0);
  return new Uint8Array(buf);
}

const KEY_TO_VK: Record<string, number> = {
  Backspace: 0x08,
  Tab: 0x09,
  Enter: 0x0d,
  Shift: 0x10,
  Control: 0x11,
  Alt: 0x12,
  Pause: 0x13,
  CapsLock: 0x14,
  Escape: 0x1b,
  ' ': 0x20,
  PageUp: 0x21,
  PageDown: 0x22,
  End: 0x23,
  Home: 0x24,
  ArrowLeft: 0x25,
  ArrowUp: 0x26,
  ArrowRight: 0x27,
  ArrowDown: 0x28,
  Insert: 0x2d,
  Delete: 0x2e,
  Meta: 0x5b,
};

export function domKeyToWindowsVK(e: KeyboardEvent): number {
  const mapped = KEY_TO_VK[e.key];
  if (mapped !== undefined) {
    return mapped;
  }
  if (e.key.length === 1) {
    const upper = e.key.toUpperCase().charCodeAt(0);
    if ((upper >= 0x30 && upper <= 0x39) || (upper >= 0x41 && upper <= 0x5a)) {
      return upper;
    }
  }
  if (e.key.startsWith('F') && e.key.length <= 3) {
    const n = Number(e.key.slice(1));
    if (n >= 1 && n <= 12) {
      return 0x6f + n;
    }
  }
  if (e.keyCode >= 1 && e.keyCode <= 254) {
    return e.keyCode;
  }
  return 0;
}

function clampUint16(v: number): number {
  const n = Math.round(v);
  if (n < 0) return 0;
  if (n > 65535) return 65535;
  return n;
}

function clampInt16(v: number): number {
  const n = Math.round(v);
  if (n < -32768) return -32768;
  if (n > 32767) return 32767;
  return n;
}
