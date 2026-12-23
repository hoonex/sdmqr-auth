/**
 * ISO/IEC 18004 QR Code Function-Pattern Masking & SDMQR Secondary Channel Framing.
 *
 * Preserves all ISO QR function patterns (3 finders, separators, alignment patterns, timing,
 * format, version) as solid squares and modulates only non-function dark data/ECC modules
 * into +-45 deg tilted ellipses. (Automated standard-decoder checks use jsQR; native smartphone
 * camera compatibility should be verified experimentally on target devices.)
 */

import QRCode from 'qrcode';
import {
  bytesToBits,
  bitsToBytes,
  getCodedBitLength,
  HAMMING_MODES,
  hammingDecodeBits,
  hammingEncodeBits,
  hammingModeFromCodeId,
} from './hamming';
import type { HammingMode, QrEccLevel } from './types';

/** Exact ISO/IEC 18004 alignment pattern center coordinates for QR Versions 1..40 */
const ALIGNMENT_CENTERS: readonly (readonly number[])[] = [
  [], // dummy 0
  [], // v1
  [6, 18],
  [6, 22],
  [6, 26],
  [6, 30],
  [6, 34],
  [6, 22, 38],
  [6, 24, 42],
  [6, 26, 46],
  [6, 28, 50],
  [6, 30, 54],
  [6, 32, 58],
  [6, 34, 62],
  [6, 26, 46, 66],
  [6, 26, 48, 70],
  [6, 26, 50, 74],
  [6, 30, 54, 78],
  [6, 30, 56, 82],
  [6, 30, 58, 86],
  [6, 34, 62, 90],
  [6, 28, 50, 72, 94],
  [6, 26, 50, 74, 98],
  [6, 30, 54, 78, 102],
  [6, 28, 54, 80, 106],
  [6, 32, 58, 84, 110],
  [6, 30, 58, 86, 114],
  [6, 34, 62, 90, 118],
  [6, 26, 50, 74, 98, 122],
  [6, 30, 54, 78, 102, 126],
  [6, 26, 52, 78, 104, 130],
  [6, 30, 56, 82, 108, 134],
  [6, 34, 60, 86, 112, 138],
  [6, 30, 58, 86, 114, 142],
  [6, 34, 62, 90, 118, 146],
  [6, 30, 54, 78, 102, 126, 150],
  [6, 24, 50, 76, 102, 128, 154],
  [6, 28, 54, 80, 106, 132, 158],
  [6, 32, 58, 84, 110, 136, 162],
  [6, 26, 54, 82, 110, 138, 166],
  [6, 30, 58, 86, 114, 142, 170],
];

const FUNCTION_MASK_CACHE = new Map<number, Uint8Array>();

/** Returns flat Uint8Array (size*size): 1 if module (r,c) is an ISO QR function pattern, 0 if data/ECC module */
export function getQrFunctionMask(version: number): Uint8Array {
  const cached = FUNCTION_MASK_CACHE.get(version);
  if (cached) return cached;

  const size = version * 4 + 17;
  const mask = new Uint8Array(size * size);
  const mark = (r: number, c: number) => {
    if (r >= 0 && r < size && c >= 0 && c < size) mask[r * size + c] = 1;
  };

  // 1. Three 7x7 finder patterns + 1-module separators + format info strips
  for (let r = 0; r <= 8; r++) {
    for (let c = 0; c <= 8; c++) mark(r, c); // TL + format
  }
  for (let r = 0; r <= 8; r++) {
    for (let c = size - 8; c < size; c++) mark(r, c); // TR + format
  }
  for (let r = size - 8; r < size; r++) {
    for (let c = 0; c <= 8; c++) mark(r, c); // BL + format + dark module
  }

  // 2. Timing patterns (row 6 and col 6)
  for (let i = 0; i < size; i++) {
    mark(6, i);
    mark(i, 6);
  }

  // 3. Alignment patterns (5x5 squares for version >= 2)
  const centers = ALIGNMENT_CENTERS[version] ?? [];
  for (const cr of centers) {
    for (const cc of centers) {
      // Skip alignment overlapping the 3 finder corners
      if ((cr <= 8 && cc <= 8) || (cr <= 8 && cc >= size - 8) || (cr >= size - 8 && cc <= 8)) {
        continue;
      }
      for (let dr = -2; dr <= 2; dr++) {
        for (let dc = -2; dc <= 2; dc++) {
          mark(cr + dr, cc + dc);
        }
      }
    }
  }

  // 4. Version info blocks (6x3 and 3x6 for version >= 7)
  if (version >= 7) {
    for (let i = 0; i < 6; i++) {
      for (let j = 0; j < 3; j++) {
        mark(i, size - 11 + j);
        mark(size - 11 + j, i);
      }
    }
  }

  FUNCTION_MASK_CACHE.set(version, mask);
  return mask;
}

export function getBottomRightAlignmentCenter(version: number): number {
  const centers = ALIGNMENT_CENTERS[version];
  if (!centers || centers.length === 0) return version * 4 + 17 - 6.5;
  return centers[centers.length - 1] + 0.5;
}

/** Fixed 3-byte (24-bit) secondary channel prefix encoded with SECDED(8,4) -> 48 ellipse bits */
export const PREFIX_RAW_BITS = 24;
export const PREFIX_CODED_BITS = 48; // 6 blocks of SECDED(8,4)
export const SIGNATURE_RAW_BITS = 512; // 64-byte Ed25519 signature
const PREFIX_MAGIC = 0x5d;

export interface SecondaryPrefix {
  hammingMode: HammingMode;
  interleave: boolean;
  keyId: number;
}

export function encodeSecondaryPrefix(prefix: SecondaryPrefix): Uint8Array {
  const raw = new Uint8Array(3);
  raw[0] = PREFIX_MAGIC;
  const modeCode = HAMMING_MODES[prefix.hammingMode].codeId & 0x07;
  raw[1] = (1 << 6) | (modeCode << 3) | (prefix.interleave ? 0x04 : 0);
  raw[2] = prefix.keyId & 0xff;
  return hammingEncodeBits(bytesToBits(raw), 'secded8_4', true);
}

export function decodeSecondaryPrefix(
  bits48: Uint8Array
): { ok: true; prefix: SecondaryPrefix; errorsCorrected: number } | { ok: false } {
  if (bits48.length < PREFIX_CODED_BITS) return { ok: false };
  const res = hammingDecodeBits(bits48.subarray(0, PREFIX_CODED_BITS), PREFIX_RAW_BITS, 'secded8_4', true);
  if (res.doubleErrorsDetected > 0) return { ok: false };
  const bytes = bitsToBytes(res.bits, 3);
  if (bytes[0] !== PREFIX_MAGIC) return { ok: false };

  const version = (bytes[1] >>> 6) & 0x03;
  const modeId = (bytes[1] >>> 3) & 0x07;
  const interleave = ((bytes[1] >>> 2) & 1) === 1;
  const mode = hammingModeFromCodeId(modeId);
  if (version !== 1 || !mode) return { ok: false };

  return {
    ok: true,
    prefix: {
      hammingMode: mode,
      interleave,
      keyId: bytes[2],
    },
    errorsCorrected: res.errorsCorrected,
  };
}

export function getTotalSecondaryBits(mode: HammingMode): number {
  return PREFIX_CODED_BITS + getCodedBitLength(SIGNATURE_RAW_BITS, mode);
}

export interface GeneratedQrMatrix {
  version: number;
  size: number;
  qrEcc: QrEccLevel;
  maskPattern: number;
  /** Flat boolean-like array (0 or 1) of length size*size */
  darkMap: Uint8Array;
  functionMask: Uint8Array;
  darkDataCoords: { row: number; col: number }[];
}

/**
 * Generates an ISO/IEC 18004 QR matrix of the smallest version (>= minVersion)
 * whose dark non-function data module count can carry `requiredEllipseBits`.
 */
export function generateHostQrMatrix(
  url: string,
  qrEcc: QrEccLevel,
  requiredEllipseBits: number,
  forcedVersion?: number
): GeneratedQrMatrix {
  const startVer = forcedVersion ?? 6;
  const endVer = forcedVersion ?? 40;

  for (let v = startVer; v <= endVer; v++) {
    let qr: ReturnType<typeof QRCode.create>;
    try {
      qr = QRCode.create(url, { errorCorrectionLevel: qrEcc, version: v });
    } catch {
      continue; // URL doesn't fit in version v -> try v+1
    }

    const size = qr.modules.size;
    const functionMask = getQrFunctionMask(v);
    const darkMap = new Uint8Array(size * size);
    const darkDataCoords: { row: number; col: number }[] = [];

    for (let r = 0; r < size; r++) {
      for (let c = 0; c < size; c++) {
        const isDark = qr.modules.get(r, c) ? 1 : 0;
        const idx = r * size + c;
        darkMap[idx] = isDark;
        if (isDark && functionMask[idx] === 0) {
          darkDataCoords.push({ row: r, col: c });
        }
      }
    }

    if (darkDataCoords.length >= requiredEllipseBits || forcedVersion !== undefined) {
      const maskPattern = (qr as unknown as { maskPattern?: number }).maskPattern ?? 0;
      return {
        version: v,
        size,
        qrEcc,
        maskPattern,
        darkMap,
        functionMask,
        darkDataCoords,
      };
    }
  }

  throw new Error(`필요한 타원 비트 수(${requiredEllipseBits}b)를 수용할 QR 버전을 찾지 못했습니다.`);
}

/**
 * Exact 15-bit QR Format Info table (ECC level + mask pattern) with BCH(15,5) minimum Hamming distance decoding!
 * Allows our verifier to read the exact (qrEcc, maskPattern) directly from the unwarped QR image!
 */
const FORMAT_MASK = 0x5412;
const ECC_BITS_TO_LEVEL: Record<number, QrEccLevel> = {
  0b01: 'L',
  0b00: 'M',
  0b11: 'Q',
  0b10: 'H',
};

function computeFormatBch(data5: number): number {
  let d = data5 << 10;
  const gen = 0x537;
  for (let bit = 14; bit >= 10; bit--) {
    if ((d >>> bit) & 1) {
      d ^= gen << (bit - 10);
    }
  }
  return ((data5 << 10) | d) ^ FORMAT_MASK;
}

const VALID_FORMAT_CODES: { code15: number; qrEcc: QrEccLevel; maskPattern: number }[] = [];
for (const eccBits of [0, 1, 2, 3]) {
  for (let mask = 0; mask < 8; mask++) {
    const data5 = (eccBits << 3) | mask;
    VALID_FORMAT_CODES.push({
      code15: computeFormatBch(data5),
      qrEcc: ECC_BITS_TO_LEVEL[eccBits],
      maskPattern: mask,
    });
  }
}

function popcount15(x: number): number {
  let c = 0;
  let v = x & 0x7fff;
  while (v) {
    v &= v - 1;
    c++;
  }
  return c;
}

/** Decodes 15-bit format code via minimum Hamming distance BCH(15,5) (corrects up to 3 bit errors!) */
export function decodeQrFormatInfo(
  raw15: number
): { qrEcc: QrEccLevel; maskPattern: number; distance: number } | null {
  let best = VALID_FORMAT_CODES[0];
  let bestDist = 99;
  for (const entry of VALID_FORMAT_CODES) {
    const d = popcount15(raw15 ^ entry.code15);
    if (d < bestDist) {
      bestDist = d;
      best = entry;
    }
  }
  return bestDist <= 3 ? { qrEcc: best.qrEcc, maskPattern: best.maskPattern, distance: bestDist } : null;
}
