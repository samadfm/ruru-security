// SPDX-License-Identifier: AGPL-3.0-only
// Zero-dependency ISO/IEC 18004 QR Code encoder (Byte mode, ECC Level L,
// Versions 1-9, up to 230 UTF-8 bytes) for local offline TOTP setup (B-001).

interface VersionSpec {
  readonly version: number;
  readonly size: number;
  readonly totalData: number;
  readonly blocks: number;
  readonly ecPerBlock: number;
  readonly align: readonly number[];
  readonly versionBits: number;
}

const SPECS: readonly VersionSpec[] = [
  { version: 1, size: 21, totalData: 19, blocks: 1, ecPerBlock: 7, align: [], versionBits: 0 },
  { version: 2, size: 25, totalData: 34, blocks: 1, ecPerBlock: 10, align: [6, 18], versionBits: 0 },
  { version: 3, size: 29, totalData: 55, blocks: 1, ecPerBlock: 15, align: [6, 22], versionBits: 0 },
  { version: 4, size: 33, totalData: 80, blocks: 1, ecPerBlock: 20, align: [6, 26], versionBits: 0 },
  { version: 5, size: 37, totalData: 108, blocks: 1, ecPerBlock: 26, align: [6, 30], versionBits: 0 },
  { version: 6, size: 41, totalData: 136, blocks: 2, ecPerBlock: 18, align: [6, 34], versionBits: 0 },
  { version: 7, size: 45, totalData: 156, blocks: 2, ecPerBlock: 20, align: [6, 22, 38], versionBits: 0x07c94 },
  { version: 8, size: 49, totalData: 194, blocks: 2, ecPerBlock: 24, align: [6, 24, 42], versionBits: 0x085bc },
  { version: 9, size: 53, totalData: 232, blocks: 2, ecPerBlock: 30, align: [6, 26, 46], versionBits: 0x09a99 },
];

// Precomputed 15-bit BCH format strings for ECC Level L (01) and masks 0..7 (XOR 0x5412).
const FORMAT_L: readonly number[] = [
  0x77c4, 0x72f3, 0x7daa, 0x789d, 0x662f, 0x6318, 0x6c41, 0x6976,
];

function gfMul(a: number, b: number): number {
  let r = 0;
  let x = a;
  let y = b;
  while (y > 0) {
    if ((y & 1) !== 0) r ^= x;
    x <<= 1;
    if ((x & 0x100) !== 0) x ^= 0x11d;
    y >>= 1;
  }
  return r;
}

function rsGenerator(degree: number): number[] {
  let poly = [1];
  let root = 1;
  for (let i = 0; i < degree; i++) {
    const next = new Array<number>(poly.length + 1).fill(0);
    for (let j = 0; j < poly.length; j++) {
      const pv = poly[j] ?? 0;
      next[j] = (next[j] ?? 0) ^ pv;
      next[j + 1] = (next[j + 1] ?? 0) ^ gfMul(pv, root);
    }
    poly = next;
    root = gfMul(root, 2);
  }
  return poly;
}

function rsRemainder(data: readonly number[], ecLen: number): number[] {
  const gen = rsGenerator(ecLen);
  const rem = new Array<number>(ecLen).fill(0);
  for (const b of data) {
    const factor = b ^ (rem[0] ?? 0);
    rem.shift();
    rem.push(0);
    for (let i = 0; i < ecLen; i++) {
      rem[i] = (rem[i] ?? 0) ^ gfMul(gen[i + 1] ?? 0, factor);
    }
  }
  return rem;
}

function buildCodewords(bytes: Uint8Array, spec: VersionSpec): number[] {
  const bits: number[] = [];
  const pushBits = (val: number, len: number): void => {
    for (let i = len - 1; i >= 0; i--) {
      bits.push((val >> i) & 1);
    }
  };
  // Mode indicator 0100 (Byte), 8-bit character count (Versions 1-9).
  pushBits(0b0100, 4);
  pushBits(bytes.length, 8);
  for (const b of bytes) {
    pushBits(b, 8);
  }
  const maxBits = spec.totalData * 8;
  const term = Math.min(4, maxBits - bits.length);
  pushBits(0, term);
  while (bits.length % 8 !== 0) bits.push(0);

  const data: number[] = [];
  for (let i = 0; i < bits.length; i += 8) {
    let v = 0;
    for (let j = 0; j < 8; j++) v = (v << 1) | (bits[i + j] ?? 0);
    data.push(v);
  }
  const padBytes = [0xec, 0x11];
  for (let i = 0; data.length < spec.totalData; i++) {
    data.push(padBytes[i % 2] ?? 0xec);
  }

  const blockSize = Math.floor(spec.totalData / spec.blocks);
  const dataBlocks: number[][] = [];
  const ecBlocks: number[][] = [];
  for (let b = 0; b < spec.blocks; b++) {
    const slice = data.slice(b * blockSize, (b + 1) * blockSize);
    dataBlocks.push(slice);
    ecBlocks.push(rsRemainder(slice, spec.ecPerBlock));
  }

  const interleaved: number[] = [];
  for (let i = 0; i < blockSize; i++) {
    for (let b = 0; b < spec.blocks; b++) interleaved.push(dataBlocks[b]?.[i] ?? 0);
  }
  for (let i = 0; i < spec.ecPerBlock; i++) {
    for (let b = 0; b < spec.blocks; b++) interleaved.push(ecBlocks[b]?.[i] ?? 0);
  }
  return interleaved;
}

function maskBit(mask: number, r: number, c: number): boolean {
  switch (mask) {
    case 0:
      return (r + c) % 2 === 0;
    case 1:
      return r % 2 === 0;
    case 2:
      return c % 3 === 0;
    case 3:
      return (r + c) % 3 === 0;
    case 4:
      return (Math.floor(r / 2) + Math.floor(c / 3)) % 2 === 0;
    case 5:
      return ((r * c) % 2) + ((r * c) % 3) === 0;
    case 6:
      return (((r * c) % 2) + ((r * c) % 3)) % 2 === 0;
    default:
      return (((r + c) % 2) + ((r * c) % 3)) % 2 === 0;
  }
}

export interface QrMatrix {
  readonly size: number;
  readonly modules: readonly boolean[]; // row-major size*size
}

/**
 * Encodes text (e.g. an otpauth://totp/ URI) into a boolean QR module grid.
 * Returns null if text exceeds Version 9 capacity (230 bytes).
 */
export function encodeQrMatrix(text: string): QrMatrix | null {
  const bytes = new TextEncoder().encode(text);
  const spec = SPECS.find((s) => bytes.length <= s.totalData - 2);
  if (!spec) return null;

  const n = spec.size;
  const grid = new Array<boolean>(n * n).fill(false);
  const func = new Array<boolean>(n * n).fill(false);

  const setFunc = (r: number, c: number, dark: boolean): void => {
    if (r < 0 || c < 0 || r >= n || c >= n) return;
    grid[r * n + c] = dark;
    func[r * n + c] = true;
  };

  // Finder patterns + separators.
  const drawFinder = (tr: number, tc: number): void => {
    for (let dr = -1; dr <= 7; dr++) {
      for (let dc = -1; dc <= 7; dc++) {
        const r = tr + dr;
        const c = tc + dc;
        if (r < 0 || c < 0 || r >= n || c >= n) continue;
        const dist = Math.max(Math.abs(dr - 3), Math.abs(dc - 3));
        setFunc(r, c, dist !== 2 && dist !== 4);
      }
    }
  };
  drawFinder(0, 0);
  drawFinder(0, n - 7);
  drawFinder(n - 7, 0);

  // Timing patterns.
  for (let i = 0; i < n; i++) {
    if (!func[6 * n + i]) setFunc(6, i, i % 2 === 0);
    if (!func[i * n + 6]) setFunc(i, 6, i % 2 === 0);
  }

  // Alignment patterns.
  // Skip only the 3 positions that overlap finder patterns. Positions on the
  // timing row/column (Versions 7+) MUST still be drawn.
  const lastAlign = spec.align.length - 1;
  for (let ai = 0; ai < spec.align.length; ai++) {
    for (let aj = 0; aj < spec.align.length; aj++) {
      if ((ai === 0 && aj === 0) || (ai === 0 && aj === lastAlign) || (ai === lastAlign && aj === 0)) continue;
      const r = spec.align[ai] ?? 0;
      const c = spec.align[aj] ?? 0;
      for (let dr = -2; dr <= 2; dr++) {
        for (let dc = -2; dc <= 2; dc++) {
          const dist = Math.max(Math.abs(dr), Math.abs(dc));
          setFunc(r + dr, c + dc, dist !== 1);
        }
      }
    }
  }

  // Reserve format info & dark module.
  const writeFormat = (mask: number): void => {
    const bits = FORMAT_L[mask] ?? 0x77c4;
    for (let i = 0; i <= 5; i++) setFunc(8, i, ((bits >> (14 - i)) & 1) === 1);
    setFunc(8, 7, ((bits >> 8) & 1) === 1);
    setFunc(8, 8, ((bits >> 7) & 1) === 1);
    setFunc(7, 8, ((bits >> 6) & 1) === 1);
    for (let i = 9; i < 15; i++) setFunc(14 - i, 8, ((bits >> (14 - i)) & 1) === 1);

    // Copy 2: bottom-left vertical (b14..b8) and top-right horizontal (b7..b0).
    for (let i = 0; i < 7; i++) setFunc(n - 1 - i, 8, ((bits >> (14 - i)) & 1) === 1);
    for (let i = 0; i < 8; i++) setFunc(8, n - 8 + i, ((bits >> (7 - i)) & 1) === 1);
    setFunc(n - 8, 8, true);
  };
  writeFormat(0);

  // Version info blocks (Versions 7-9).
  if (spec.versionBits !== 0) {
    for (let i = 0; i < 18; i++) {
      const dark = ((spec.versionBits >> i) & 1) === 1;
      const a = Math.floor(i / 3);
      const b = n - 11 + (i % 3);
      setFunc(a, b, dark);
      setFunc(b, a, dark);
    }
  }

  // Place data bits in upward/downward zigzag columns.
  const codewords = buildCodewords(bytes, spec);
  let bitIdx = 0;
  let upward = true;
  for (let right = n - 1; right >= 1; right -= 2) {
    if (right === 6) right = 5;
    for (let step = 0; step < n; step++) {
      const r = upward ? n - 1 - step : step;
      for (let j = 0; j < 2; j++) {
        const c = right - j;
        if (func[r * n + c]) continue;
        let dark = false;
        if (bitIdx < codewords.length * 8) {
          dark = (((codewords[bitIdx >> 3] ?? 0) >> (7 - (bitIdx & 7))) & 1) === 1;
          bitIdx++;
        }
        grid[r * n + c] = dark;
      }
    }
    upward = !upward;
  }

  // Apply mask 0 (checkerboard) and write matching format bits.
  const chosenMask = 0;
  for (let r = 0; r < n; r++) {
    for (let c = 0; c < n; c++) {
      if (!func[r * n + c] && maskBit(chosenMask, r, c)) {
        grid[r * n + c] = !(grid[r * n + c] ?? false);
      }
    }
  }
  writeFormat(chosenMask);

  return { size: n, modules: grid };
}
