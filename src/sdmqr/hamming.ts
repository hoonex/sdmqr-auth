/**
 * Generalized Hamming Codes & Extended Hamming SECDED(8,4) + Block Bit Interleaver.
 *
 * Implements all comparison modes for Experiment #4:
 *  - none             : (1, 1)   — 0% overhead, 0 error correction (baseline)
 *  - hamming31_26     : (31, 26) — 19.2% overhead, 1-bit correction per 31 bits
 *  - hamming15_11     : (15, 11) — 36.4% overhead, 1-bit correction per 15 bits
 *  - hamming7_4       : (7, 4)   — 75.0% overhead, 1-bit correction per 7 bits
 *  - secded8_4        : (8, 4)   — 100.0% overhead, 1-bit correction + 2-bit detection (SECDED)
 *  - hamming7_4_rep2  : (14, 4)  — Soft-combined dual Hamming(7,4) for harsh camera/print conditions
 */

import type { HammingMode, HammingModeInfo } from './types';

export const HAMMING_MODES: Record<HammingMode, HammingModeInfo> = {
  none: {
    id: 'none',
    codeId: 0,
    label: '해밍코드 없음 (Raw)',
    shortLabel: 'Raw (1,1)',
    n: 1,
    k: 1,
    codeRate: 1.0,
    correctBitsPerBlock: 0,
    detectDoubleBit: false,
    description: '오류정정 없음 — 1비트만 틀려도 전자서명 검증 실패 (비교 기준선)',
  },
  hamming31_26: {
    id: 'hamming31_26',
    codeId: 1,
    label: 'Hamming(31, 26)',
    shortLabel: 'H(31,26)',
    n: 31,
    k: 26,
    codeRate: 26 / 31,
    correctBitsPerBlock: 1,
    detectDoubleBit: false,
    description: '고효율(83.9%) · 작은 QR 크기 유지 · 31비트당 1비트 오류 정정',
  },
  hamming15_11: {
    id: 'hamming15_11',
    codeId: 2,
    label: 'Hamming(15, 11)',
    shortLabel: 'H(15,11)',
    n: 15,
    k: 11,
    codeRate: 11 / 15,
    correctBitsPerBlock: 1,
    detectDoubleBit: false,
    description: '균형형(73.3%) · 실전 촬영 안정성과 QR 크기 간 최적 밸런스',
  },
  hamming7_4: {
    id: 'hamming7_4',
    codeId: 3,
    label: 'Hamming(7, 4)',
    shortLabel: 'H(7,4)',
    n: 7,
    k: 4,
    codeRate: 4 / 7,
    correctBitsPerBlock: 1,
    detectDoubleBit: false,
    description: '고신뢰(57.1%) · 7비트마다 1비트 정정 · 교과서 표준 해밍코드',
  },
  secded8_4: {
    id: 'secded8_4',
    codeId: 4,
    label: 'SECDED(8, 4) 확장 해밍',
    shortLabel: 'SECDED(8,4)',
    n: 8,
    k: 4,
    codeRate: 0.5,
    correctBitsPerBlock: 1,
    detectDoubleBit: true,
    description: '1비트 정정 + 전체 패리티로 2비트 오류 검출(DED)까지 지원',
  },
  hamming7_4_rep2: {
    id: 'hamming7_4_rep2',
    codeId: 5,
    label: 'Hamming(7,4) × 2 (소프트 결합)',
    shortLabel: 'H(7,4)×2',
    n: 14,
    k: 4,
    codeRate: 4 / 14,
    correctBitsPerBlock: 2,
    detectDoubleBit: false,
    description: '2중 반복 + 타원 기울기 신뢰도 합산(MRC) + 해밍 정정 (극한 인쇄/촬영용)',
  },
};

export const HAMMING_MODE_LIST: HammingModeInfo[] = [
  HAMMING_MODES.none,
  HAMMING_MODES.hamming31_26,
  HAMMING_MODES.hamming15_11,
  HAMMING_MODES.hamming7_4,
  HAMMING_MODES.secded8_4,
  HAMMING_MODES.hamming7_4_rep2,
];

export function hammingModeFromCodeId(codeId: number): HammingMode | null {
  for (const m of HAMMING_MODE_LIST) {
    if (m.codeId === codeId) return m.id;
  }
  return null;
}

function isPowerOfTwo(x: number): boolean {
  return x > 0 && (x & (x - 1)) === 0;
}

/** Encodes a single k-bit block into n = 2^r - 1 bits using standard 1-indexed Hamming parity positions */
function encodeStandardHammingBlock(dataBits: Uint8Array, r: number): Uint8Array {
  const n = (1 << r) - 1;
  const cw = new Uint8Array(n + 1); // 1-indexed [1..n]
  let dIdx = 0;
  for (let pos = 1; pos <= n; pos++) {
    if (!isPowerOfTwo(pos)) {
      cw[pos] = dIdx < dataBits.length ? dataBits[dIdx++] & 1 : 0;
    }
  }
  // Calculate each parity bit at 2^j
  for (let j = 0; j < r; j++) {
    const pPos = 1 << j;
    let parity = 0;
    for (let pos = 1; pos <= n; pos++) {
      if ((pos & pPos) !== 0 && pos !== pPos) {
        parity ^= cw[pos];
      }
    }
    cw[pPos] = parity;
  }
  return cw.slice(1); // 0-indexed [0..n-1]
}

/** Decodes a single n = 2^r - 1 Hamming codeword, returning k data bits and whether 1 bit was corrected */
function decodeStandardHammingBlock(
  cw0: Uint8Array,
  r: number
): { data: Uint8Array; corrected: number } {
  const n = (1 << r) - 1;
  const k = n - r;
  const cw = new Uint8Array(n + 1);
  for (let i = 0; i < n; i++) cw[i + 1] = cw0[i] & 1;

  let syndrome = 0;
  for (let j = 0; j < r; j++) {
    const pPos = 1 << j;
    let parity = 0;
    for (let pos = 1; pos <= n; pos++) {
      if ((pos & pPos) !== 0) {
        parity ^= cw[pos];
      }
    }
    if (parity) syndrome |= pPos;
  }

  let corrected = 0;
  if (syndrome >= 1 && syndrome <= n) {
    cw[syndrome] ^= 1;
    corrected = 1;
  }

  const data = new Uint8Array(k);
  let dIdx = 0;
  for (let pos = 1; pos <= n; pos++) {
    if (!isPowerOfTwo(pos)) {
      data[dIdx++] = cw[pos];
    }
  }
  return { data, corrected };
}

/** Extended Hamming SECDED(8,4): bit 0 = overall even parity, bits 1..7 = Hamming(7,4) */
export function encodeSecded84Block(data4: Uint8Array): Uint8Array {
  const h7 = encodeStandardHammingBlock(data4, 3);
  const out = new Uint8Array(8);
  let overall = 0;
  for (let i = 0; i < 7; i++) {
    out[i + 1] = h7[i];
    overall ^= h7[i];
  }
  out[0] = overall;
  return out;
}

export function decodeSecded84Block(
  cw8: Uint8Array
): { data: Uint8Array; corrected: number; doubleErrorDetected: boolean } {
  let overall = 0;
  for (let i = 0; i < 8; i++) overall ^= cw8[i] & 1;

  // Compute Hamming(7,4) syndrome on positions 1..7
  let syndrome = 0;
  for (let j = 0; j < 3; j++) {
    const pPos = 1 << j;
    let p = 0;
    for (let pos = 1; pos <= 7; pos++) {
      if ((pos & pPos) !== 0) p ^= cw8[pos] & 1;
    }
    if (p) syndrome |= pPos;
  }

  const fixed = new Uint8Array(cw8);
  let corrected = 0;
  let doubleErrorDetected = false;

  if (syndrome === 0 && overall === 0) {
    // 0 errors
  } else if (syndrome === 0 && overall === 1) {
    // 1-bit error in overall parity bit 0
    fixed[0] ^= 1;
    corrected = 1;
  } else if (syndrome !== 0 && overall === 1) {
    // Single-bit error at position `syndrome` (1..7)
    fixed[syndrome] ^= 1;
    corrected = 1;
  } else {
    // syndrome !== 0 && overall === 0 -> 2-bit error detected!
    doubleErrorDetected = true;
  }

  // Extract 4 data bits at 1-indexed positions 3, 5, 6, 7
  const data = new Uint8Array([fixed[3], fixed[5], fixed[6], fixed[7]]);
  return { data, corrected, doubleErrorDetected };
}

export function bytesToBits(bytes: Uint8Array): Uint8Array {
  const out = new Uint8Array(bytes.length * 8);
  for (let i = 0; i < out.length; i++) {
    out[i] = (bytes[i >> 3] >>> (7 - (i & 7))) & 1;
  }
  return out;
}

export function bitsToBytes(bits: Uint8Array, byteLen: number): Uint8Array {
  const out = new Uint8Array(byteLen);
  const maxBits = Math.min(bits.length, byteLen * 8);
  for (let i = 0; i < maxBits; i++) {
    if (bits[i]) {
      out[i >> 3] |= 1 << (7 - (i & 7));
    }
  }
  return out;
}

/** Computes exact coded bit length for `rawBitCount` payload bits under `mode` */
export function getCodedBitLength(rawBitCount: number, mode: HammingMode): number {
  const info = HAMMING_MODES[mode];
  const blocks = Math.ceil(rawBitCount / info.k);
  return blocks * info.n;
}

/**
 * Encodes an arbitrary bit array with the selected Hamming/SECDED code + optional block interleaving.
 * Interleaving distributes consecutive bits of each Hamming codeword across the full QR area so
 * localized smudges/scratches cause at most 1 bit error per Hamming codeword!
 */
export function hammingEncodeBits(
  rawBits: Uint8Array,
  mode: HammingMode,
  interleave = true
): Uint8Array {
  if (mode === 'none') {
    return new Uint8Array(rawBits);
  }

  const info = HAMMING_MODES[mode];
  const blockCount = Math.ceil(rawBits.length / info.k);
  const blocks: Uint8Array[] = new Array(blockCount);

  for (let b = 0; b < blockCount; b++) {
    const chunk = new Uint8Array(info.k);
    const start = b * info.k;
    for (let j = 0; j < info.k && start + j < rawBits.length; j++) {
      chunk[j] = rawBits[start + j] & 1;
    }

    if (mode === 'hamming31_26') {
      blocks[b] = encodeStandardHammingBlock(chunk, 5);
    } else if (mode === 'hamming15_11') {
      blocks[b] = encodeStandardHammingBlock(chunk, 4);
    } else if (mode === 'hamming7_4') {
      blocks[b] = encodeStandardHammingBlock(chunk, 3);
    } else if (mode === 'secded8_4') {
      blocks[b] = encodeSecded84Block(chunk);
    } else {
      // hamming7_4_rep2: two copies of Hamming(7,4) (14 bits total)
      const h7 = encodeStandardHammingBlock(chunk, 3);
      const rep = new Uint8Array(14);
      rep.set(h7, 0);
      rep.set(h7, 7);
      blocks[b] = rep;
    }
  }

  const out = new Uint8Array(blockCount * info.n);
  if (interleave) {
    let w = 0;
    for (let pos = 0; pos < info.n; pos++) {
      for (let b = 0; b < blockCount; b++) {
        out[w++] = blocks[b][pos];
      }
    }
  } else {
    for (let b = 0; b < blockCount; b++) {
      out.set(blocks[b], b * info.n);
    }
  }
  return out;
}

export interface HammingDecodeOutcome {
  bits: Uint8Array;
  blocksTotal: number;
  errorsCorrected: number;
  doubleErrorsDetected: number;
}

/**
 * Decodes a received bit stream (with optional signed soft orientation scores `softScores` where <0 = bit 0, >=0 = bit 1).
 * For `hamming7_4_rep2`, sums signed soft scores across both copies (Maximum-Ratio Combining) before Hamming(7,4) correction!
 */
export function hammingDecodeBits(
  receivedBits: Uint8Array,
  rawBitCount: number,
  mode: HammingMode,
  interleave = true,
  softScores?: Float32Array
): HammingDecodeOutcome {
  if (mode === 'none') {
    return {
      bits: receivedBits.slice(0, rawBitCount),
      blocksTotal: rawBitCount,
      errorsCorrected: 0,
      doubleErrorsDetected: 0,
    };
  }

  const info = HAMMING_MODES[mode];
  const blockCount = Math.ceil(rawBitCount / info.k);
  const blocks: Uint8Array[] = Array.from({ length: blockCount }, () => new Uint8Array(info.n));
  const softBlocks: Float32Array[] | null = softScores
    ? Array.from({ length: blockCount }, () => new Float32Array(info.n))
    : null;

  if (interleave) {
    let r = 0;
    for (let pos = 0; pos < info.n; pos++) {
      for (let b = 0; b < blockCount; b++) {
        blocks[b][pos] = r < receivedBits.length ? receivedBits[r] & 1 : 0;
        if (softBlocks && softScores) {
          softBlocks[b][pos] = r < softScores.length ? softScores[r] : 0;
        }
        r++;
      }
    }
  } else {
    for (let b = 0; b < blockCount; b++) {
      const start = b * info.n;
      for (let pos = 0; pos < info.n; pos++) {
        const idx = start + pos;
        blocks[b][pos] = idx < receivedBits.length ? receivedBits[idx] & 1 : 0;
        if (softBlocks && softScores) {
          softBlocks[b][pos] = idx < softScores.length ? softScores[idx] : 0;
        }
      }
    }
  }

  const outBits = new Uint8Array(blockCount * info.k);
  let errorsCorrected = 0;
  let doubleErrorsDetected = 0;

  for (let b = 0; b < blockCount; b++) {
    let data: Uint8Array;
    if (mode === 'hamming31_26') {
      const res = decodeStandardHammingBlock(blocks[b], 5);
      data = res.data;
      errorsCorrected += res.corrected;
    } else if (mode === 'hamming15_11') {
      const res = decodeStandardHammingBlock(blocks[b], 4);
      data = res.data;
      errorsCorrected += res.corrected;
    } else if (mode === 'hamming7_4') {
      const res = decodeStandardHammingBlock(blocks[b], 3);
      data = res.data;
      errorsCorrected += res.corrected;
    } else if (mode === 'secded8_4') {
      const res = decodeSecded84Block(blocks[b]);
      data = res.data;
      errorsCorrected += res.corrected;
      if (res.doubleErrorDetected) doubleErrorsDetected++;
    } else {
      // hamming7_4_rep2: soft-combine both 7-bit halves before Hamming(7,4) decoding!
      const merged = new Uint8Array(7);
      let repDisagreements = 0;
      for (let i = 0; i < 7; i++) {
        const b1 = blocks[b][i];
        const b2 = blocks[b][i + 7];
        if (b1 === b2) {
          merged[i] = b1;
        } else {
          repDisagreements++;
          if (softBlocks) {
            const sum = softBlocks[b][i] + softBlocks[b][i + 7];
            merged[i] = sum >= 0 ? 1 : 0;
          } else {
            merged[i] = b1;
          }
        }
      }
      const res = decodeStandardHammingBlock(merged, 3);
      data = res.data;
      errorsCorrected += res.corrected + repDisagreements;
    }
    outBits.set(data, b * info.k);
  }

  return {
    bits: outBits.slice(0, rawBitCount),
    blocksTotal: blockCount,
    errorsCorrected,
    doubleErrorsDetected,
  };
}
