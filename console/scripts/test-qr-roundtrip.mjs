// SPDX-License-Identifier: AGPL-3.0-only
// Independent ISO/IEC 18004 QR Code verifier & decoder test for console/src/lib/qr.ts
// covering Versions 1 through 9.
// Verifies: finder patterns, timing patterns, EVERY alignment pattern (exact
// regression for Versions 7-9!), BOTH format copies, version info blocks,
// unmasking, GF(256) Reed-Solomon syndromes == 0 on every block, and exact UTF-8 round-trip.

import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import ts from 'typescript';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const qrTsPath = path.resolve(__dirname, '../src/lib/qr.ts');
const qrSource = fs.readFileSync(qrTsPath, 'utf8');
const transpiled = ts.transpileModule(qrSource, {
  compilerOptions: {
    module: ts.ModuleKind.CommonJS,
    target: ts.ScriptTarget.ES2022,
  },
}).outputText;

const mod = { exports: {} };
new Function('exports', 'module', transpiled)(mod.exports, mod);
const { encodeQrMatrix } = mod.exports;

const SPECS = [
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

const FORMAT_L = [0x77c4, 0x72f3, 0x7daa, 0x789d, 0x662f, 0x6318, 0x6c41, 0x6976];

function gfMul(a, b) {
  let r = 0;
  let x = a;
  let y = b;
  while (y > 0) {
    if (y & 1) r ^= x;
    x <<= 1;
    if (x & 0x100) x ^= 0x11d;
    y >>= 1;
  }
  return r;
}

function verifyReedSolomonZeroSyndrome(codewordBlock, ecLen) {
  // Evaluate codeword polynomial at alpha^0 .. alpha^(ecLen-1).
  let root = 1;
  for (let i = 0; i < ecLen; i++) {
    let val = 0;
    for (const cw of codewordBlock) {
      val = gfMul(val, root) ^ cw;
    }
    assert.equal(val, 0, `Reed-Solomon syndrome S_${i} != 0 (got ${val})`);
    root = gfMul(root, 2);
  }
}

function maskBit(mask, r, c) {
  switch (mask) {
    case 0: return (r + c) % 2 === 0;
    case 1: return r % 2 === 0;
    case 2: return c % 3 === 0;
    case 3: return (r + c) % 3 === 0;
    case 4: return (Math.floor(r / 2) + Math.floor(c / 3)) % 2 === 0;
    case 5: return ((r * c) % 2) + ((r * c) % 3) === 0;
    case 6: return (((r * c) % 2) + ((r * c) % 3)) % 2 === 0;
    default: return (((r + c) % 2) + ((r * c) % 3)) % 2 === 0;
  }
}

function decodeAndVerifyQrMatrix(qr) {
  const n = qr.size;
  const spec = SPECS.find((s) => s.size === n);
  assert.ok(spec, `Unsupported QR size ${n}`);
  assert.equal(qr.modules.length, n * n, 'module grid length mismatch');

  const at = (r, c) => Boolean(qr.modules[r * n + c]);
  const func = new Array(n * n).fill(false);
  const markFunc = (r, c) => {
    if (r >= 0 && c >= 0 && r < n && c < n) func[r * n + c] = true;
  };

  // 1. Verify all 3 finder patterns + separators.
  for (const [tr, tc] of [[0, 0], [0, n - 7], [n - 7, 0]]) {
    for (let dr = -1; dr <= 7; dr++) {
      for (let dc = -1; dc <= 7; dc++) {
        const r = tr + dr;
        const c = tc + dc;
        if (r < 0 || c < 0 || r >= n || c >= n) continue;
        const dist = Math.max(Math.abs(dr - 3), Math.abs(dc - 3));
        const want = dist !== 2 && dist !== 4;
        assert.equal(at(r, c), want, `V${spec.version} finder mismatch at (${r},${c})`);
        markFunc(r, c);
      }
    }
  }

  // 2. Verify EVERY alignment pattern (critical regression check for Versions 7-9!).
  const lastAlign = spec.align.length - 1;
  for (let ai = 0; ai < spec.align.length; ai++) {
    for (let aj = 0; aj < spec.align.length; aj++) {
      if ((ai === 0 && aj === 0) || (ai === 0 && aj === lastAlign) || (ai === lastAlign && aj === 0)) continue;
      const cr = spec.align[ai];
      const cc = spec.align[aj];
      for (let dr = -2; dr <= 2; dr++) {
        for (let dc = -2; dc <= 2; dc++) {
          const dist = Math.max(Math.abs(dr), Math.abs(dc));
          const want = dist !== 1;
          assert.equal(
            at(cr + dr, cc + dc),
            want,
            `V${spec.version} alignment pattern (${cr},${cc}) mismatch at (${cr + dr},${cc + dc})`
          );
          markFunc(cr + dr, cc + dc);
        }
      }
    }
  }

  // 3. Verify timing patterns (outside finder/alignment overlap).
  for (let i = 0; i < n; i++) {
    if (!func[6 * n + i]) {
      assert.equal(at(6, i), i % 2 === 0, `V${spec.version} horizontal timing mismatch at col ${i}`);
      markFunc(6, i);
    }
    if (!func[i * n + 6]) {
      assert.equal(at(i, 6), i % 2 === 0, `V${spec.version} vertical timing mismatch at row ${i}`);
      markFunc(i, 6);
    }
  }

  // 4. Verify BOTH format info copies and extract mask.
  let fmt1 = 0;
  for (let i = 0; i <= 5; i++) {
    fmt1 = (fmt1 << 1) | (at(8, i) ? 1 : 0);
    markFunc(8, i);
  }
  fmt1 = (fmt1 << 1) | (at(8, 7) ? 1 : 0); markFunc(8, 7);
  fmt1 = (fmt1 << 1) | (at(8, 8) ? 1 : 0); markFunc(8, 8);
  fmt1 = (fmt1 << 1) | (at(7, 8) ? 1 : 0); markFunc(7, 8);
  for (let i = 9; i < 15; i++) {
    fmt1 = (fmt1 << 1) | (at(14 - i, 8) ? 1 : 0);
    markFunc(14 - i, 8);
  }

  let fmt2 = 0;
  for (let i = 0; i < 7; i++) {
    fmt2 = (fmt2 << 1) | (at(n - 1 - i, 8) ? 1 : 0);
    markFunc(n - 1 - i, 8);
  }
  for (let i = 0; i < 8; i++) {
    fmt2 = (fmt2 << 1) | (at(8, n - 8 + i) ? 1 : 0);
    markFunc(8, n - 8 + i);
  }
  assert.equal(at(n - 8, 8), true, `V${spec.version} dark module missing`);
  markFunc(n - 8, 8);

  assert.equal(fmt1, fmt2, `V${spec.version} format copies disagree: 0x${fmt1.toString(16)} vs 0x${fmt2.toString(16)}`);
  const mask = FORMAT_L.indexOf(fmt1);
  assert.notEqual(mask, -1, `V${spec.version} unrecognized ECC-L format bits 0x${fmt1.toString(16)}`);

  // 5. Verify Version info blocks (Versions 7-9).
  if (spec.versionBits !== 0) {
    let vTopRight = 0;
    let vBotLeft = 0;
    for (let i = 0; i < 18; i++) {
      const a = Math.floor(i / 3);
      const b = n - 11 + (i % 3);
      if (at(a, b)) vTopRight |= 1 << i;
      if (at(b, a)) vBotLeft |= 1 << i;
      markFunc(a, b);
      markFunc(b, a);
    }
    assert.equal(vTopRight, spec.versionBits, `V${spec.version} top-right version bits mismatch`);
    assert.equal(vBotLeft, spec.versionBits, `V${spec.version} bottom-left version bits mismatch`);
  }

  // 6. Read & unmask zigzag data+ECC codewords.
  const totalCodewords = spec.totalData + spec.blocks * spec.ecPerBlock;
  const bits = [];
  let upward = true;
  for (let right = n - 1; right >= 1; right -= 2) {
    if (right === 6) right = 5;
    for (let step = 0; step < n; step++) {
      const r = upward ? n - 1 - step : step;
      for (let j = 0; j < 2; j++) {
        const c = right - j;
        if (func[r * n + c]) continue;
        let bit = at(r, c);
        if (maskBit(mask, r, c)) bit = !bit;
        bits.push(bit ? 1 : 0);
      }
    }
    upward = !upward;
  }

  const codewords = [];
  for (let i = 0; i < totalCodewords; i++) {
    let cw = 0;
    for (let j = 0; j < 8; j++) {
      cw = (cw << 1) | (bits[i * 8 + j] ?? 0);
    }
    codewords.push(cw);
  }

  // 7. De-interleave blocks and verify GF(256) Reed-Solomon zero syndromes.
  const blockSize = Math.floor(spec.totalData / spec.blocks);
  const dataBlocks = Array.from({ length: spec.blocks }, () => []);
  const ecBlocks = Array.from({ length: spec.blocks }, () => []);
  let cursor = 0;
  for (let i = 0; i < blockSize; i++) {
    for (let b = 0; b < spec.blocks; b++) dataBlocks[b].push(codewords[cursor++]);
  }
  for (let i = 0; i < spec.ecPerBlock; i++) {
    for (let b = 0; b < spec.blocks; b++) ecBlocks[b].push(codewords[cursor++]);
  }
  for (let b = 0; b < spec.blocks; b++) {
    verifyReedSolomonZeroSyndrome([...dataBlocks[b], ...ecBlocks[b]], spec.ecPerBlock);
  }

  // 8. Decode Byte-mode payload back to UTF-8 string.
  const dataStream = dataBlocks.flat();
  const dataBits = [];
  for (const cw of dataStream) {
    for (let i = 7; i >= 0; i--) dataBits.push((cw >> i) & 1);
  }
  const readBits = (pos, count) => {
    let v = 0;
    for (let i = 0; i < count; i++) v = (v << 1) | (dataBits[pos + i] ?? 0);
    return v;
  };
  const mode = readBits(0, 4);
  assert.equal(mode, 0b0100, `V${spec.version} expected Byte mode (0100), got ${mode}`);
  const len = readBits(4, 8);
  const outBytes = new Uint8Array(len);
  for (let i = 0; i < len; i++) {
    outBytes[i] = readBits(12 + i * 8, 8);
  }
  return { version: spec.version, text: new TextDecoder().decode(outBytes) };
}

// Build exact test cases hitting every Version 1..9 cleanly.
const versionTests = [
  { version: 1, text: 'Ruru:V1-check-17B' }, // 17 B -> V1 (cap 17)
  { version: 2, text: 'otpauth://totp/Ruru:v2@home.nz' }, // 30 B -> V2 (cap 32)
  { version: 3, text: 'otpauth://totp/Ruru:v3@home.nz?secret=JBSWY3DPEHPK' }, // 50 B -> V3 (cap 53)
  { version: 4, text: 'otpauth://totp/Ruru:sam@home.nz?secret=JBSWY3DPEHPK3PXP&issuer=Ruru' }, // 67 B -> V4 (cap 78)
  { version: 5, text: 'otpauth://totp/Ruru:sam@home.nz?secret=JBSWY3DPEHPK3PXP3PXP3PXP3PXP&issuer=Ruru&algorithm=SHA1&digits=6' }, // 102 B -> V5 (cap 106)
  { version: 6, text: 'otpauth://totp/Ruru:owner.admin.ruru@example.org?secret=JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP&issuer=Ruru&algorithm=SHA1&digits=6&period=30' }, // 134 B -> V6 (cap 134)
  { version: 7, text: 'otpauth://totp/Ruru%20Security:example.account@example.co.nz?secret=JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP&issuer=Ruru%20Security&algorithm=SHA1&digits=6' }, // 147 B -> V7 (cap 154)
  { version: 8, text: 'otpauth://totp/My%20Ruru%20Server:example.account@example.co.nz?secret=JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP&issuer=My%20Ruru%20Server&algorithm=SHA1&digits=6&period=30' }, // 163 B -> V8 (cap 192)
  { version: 9, text: 'otpauth://totp/Ruru:example.account.verylong.organization.account@example.co.nz?secret=JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP&issuer=Ruru&algorithm=SHA1&digits=6&period=30&pad=0123456789012345678901234567890123456789012345678901234567' }, // 220 B -> V9 (cap 230)
];

const seenVersions = new Set();
for (const tc of versionTests) {
  const qr = encodeQrMatrix(tc.text);
  assert.ok(qr !== null, `encodeQrMatrix returned null for V${tc.version} (${tc.text.length} bytes)`);
  const decoded = decodeAndVerifyQrMatrix(qr);
  assert.equal(decoded.version, tc.version, `expected V${tc.version} for ${tc.text.length}B payload, got V${decoded.version}`);
  assert.equal(decoded.text, tc.text, `round-trip text mismatch on V${tc.version}`);
  seenVersions.add(decoded.version);
}

for (let v = 1; v <= 9; v++) {
  assert.ok(seenVersions.has(v), `QR Version ${v} was not covered`);
}

// Oversized payload (> 230 bytes) returns null cleanly.
assert.equal(encodeQrMatrix('x'.repeat(231)), null, 'expected >230 bytes to return null');

console.log(`QR round-trip verified across all 9 Versions (V1..V9, alignment patterns + format copies + RS syndromes == 0).`);
