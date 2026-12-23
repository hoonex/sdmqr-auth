/**
 * SDMQR Computer Vision Pipeline & Qshing Verifier
 *
 * Step-by-step verification from a smartphone camera frame or photograph:
 *  1. Locate QR & decode primary URL via standard jsQR (fast downscale + full-res mapping).
 *  2. Compute projective Homography from the 4 ISO reference points (3 finders + bottom-right alignment)
 *     with iterative sub-pixel dark-core centroid refinement -> unwarp QR perfectly flat!
 *  3. Extract QR Format Info (BCH(15,5), both copies) -> regenerate exact canonical QR matrix
 *     for zero bit-slip dark-module synchronization (with adaptive fallback for non-standard encoders).
 *  4. Demodulate each dark data cell's ellipse orientation via translation-invariant 2nd-order central
 *     moments: r = 2*mu11 / (mu20 + mu02) in [-1, +1]; r < 0 -> '/' (0), r >= 0 -> '\' (1).
 *  5. Decode 48-bit SECDED(8,4) prefix -> decode Hamming-protected 512-bit Ed25519 signature ->
 *     verify against trusted public key & classify Qshing attack type!
 */

import jsQR from 'jsqr';
import QRCode from 'qrcode';
import { bytesToHex, hexToBytes, signUrlEd25519, verifyUrlEd25519 } from './crypto';
import {
  bitsToBytes,
  bytesToBits,
  getCodedBitLength,
  HAMMING_MODES,
  hammingDecodeBits,
  hammingEncodeBits,
} from './hamming';
import {
  decodeQrFormatInfo,
  decodeSecondaryPrefix,
  encodeSecondaryPrefix,
  getBottomRightAlignmentCenter,
  getQrFunctionMask,
  PREFIX_CODED_BITS,
  SIGNATURE_RAW_BITS,
} from './qrLayout';
import type {
  GroundTruthComparison,
  HammingMode,
  OrientationSample,
  Point2D,
  QrEccLevel,
  RawImage,
  VerifyResult,
} from './types';

/** Solves 8x8 linear system for projective Homography mapping src[i] -> dst[i] */
export function computeHomography(
  src: [Point2D, Point2D, Point2D, Point2D],
  dst: [Point2D, Point2D, Point2D, Point2D]
): Float64Array | null {
  const A: number[][] = [];
  const b: number[] = [];

  for (let i = 0; i < 4; i++) {
    const { x, y } = src[i];
    const { x: u, y: v } = dst[i];
    A.push([x, y, 1, 0, 0, 0, -u * x, -u * y]);
    b.push(u);
    A.push([0, 0, 0, x, y, 1, -v * x, -v * y]);
    b.push(v);
  }

  // Gaussian elimination with partial pivoting
  const n = 8;
  for (let col = 0; col < n; col++) {
    let pivotRow = col;
    let maxVal = Math.abs(A[col][col]);
    for (let r = col + 1; r < n; r++) {
      const val = Math.abs(A[r][col]);
      if (val > maxVal) {
        maxVal = val;
        pivotRow = r;
      }
    }
    if (maxVal < 1e-12) return null;

    if (pivotRow !== col) {
      [A[col], A[pivotRow]] = [A[pivotRow], A[col]];
      [b[col], b[pivotRow]] = [b[pivotRow], b[col]];
    }

    const pivot = A[col][col];
    for (let j = col; j < n; j++) A[col][j] /= pivot;
    b[col] /= pivot;

    for (let r = 0; r < n; r++) {
      if (r === col) continue;
      const factor = A[r][col];
      if (factor === 0) continue;
      for (let j = col; j < n; j++) A[r][j] -= factor * A[col][j];
      b[r] -= factor * b[col];
    }
  }

  return new Float64Array([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7], 1]);
}

export function applyHomography(H: Float64Array, x: number, y: number): Point2D {
  const w = H[6] * x + H[7] * y + H[8];
  const invW = Math.abs(w) > 1e-12 ? 1 / w : 1;
  return {
    x: (H[0] * x + H[1] * y + H[2]) * invW,
    y: (H[3] * x + H[4] * y + H[5]) * invW,
  };
}

/** Area-averaging downscaler (suppresses sensor ISO noise while shrinking for fast jsQR detection) */
function downscaleAreaAverage(img: RawImage, maxDim: number): { scaled: RawImage; scale: number } {
  const longest = Math.max(img.width, img.height);
  if (longest <= maxDim) return { scaled: img, scale: 1 };

  const scale = maxDim / longest;
  const w = Math.max(1, Math.round(img.width * scale));
  const h = Math.max(1, Math.round(img.height * scale));
  const out = new Uint8ClampedArray(w * h * 4);
  const src = img.data;
  const sw = img.width;
  const sh = img.height;
  const invScale = 1 / scale;

  for (let y = 0; y < h; y++) {
    const sy0 = Math.floor(y * invScale);
    const sy1 = Math.min(sh, Math.max(sy0 + 1, Math.ceil((y + 1) * invScale)));
    for (let x = 0; x < w; x++) {
      const sx0 = Math.floor(x * invScale);
      const sx1 = Math.min(sw, Math.max(sx0 + 1, Math.ceil((x + 1) * invScale)));

      let rSum = 0;
      let gSum = 0;
      let bSum = 0;
      let cnt = 0;
      for (let sy = sy0; sy < sy1; sy++) {
        let off = (sy * sw + sx0) * 4;
        for (let sx = sx0; sx < sx1; sx++) {
          rSum += src[off];
          gSum += src[off + 1];
          bSum += src[off + 2];
          off += 4;
          cnt++;
        }
      }
      const dstIdx = (y * w + x) * 4;
      const invCnt = 1 / Math.max(1, cnt);
      out[dstIdx] = (rSum * invCnt + 0.5) | 0;
      out[dstIdx + 1] = (gSum * invCnt + 0.5) | 0;
      out[dstIdx + 2] = (bSum * invCnt + 0.5) | 0;
      out[dstIdx + 3] = 255;
    }
  }
  return { scaled: { data: out, width: w, height: h }, scale };
}

/** Fast separable box blur on grayscale RGBA copy (only for noisy jsQR finder detection, never touches original!) */
function boxDenoiseCopy(img: RawImage, radius: number): RawImage {
  const w = img.width;
  const h = img.height;
  const gray = new Float32Array(w * h);
  const d = img.data;
  for (let i = 0; i < w * h; i++) {
    const o = i * 4;
    gray[i] = 0.299 * d[o] + 0.587 * d[o + 1] + 0.114 * d[o + 2];
  }

  const tmp = new Float32Array(w * h);
  const win = radius * 2 + 1;

  for (let y = 0; y < h; y++) {
    const row = y * w;
    let acc = 0;
    for (let k = -radius; k <= radius; k++) {
      acc += gray[row + Math.max(0, Math.min(w - 1, k))];
    }
    for (let x = 0; x < w; x++) {
      tmp[row + x] = acc / win;
      const outX = Math.max(0, x - radius);
      const inX = Math.min(w - 1, x + radius + 1);
      acc += gray[row + inX] - gray[row + outX];
    }
  }

  const out = new Uint8ClampedArray(w * h * 4);
  for (let x = 0; x < w; x++) {
    let acc = 0;
    for (let k = -radius; k <= radius; k++) {
      acc += tmp[Math.max(0, Math.min(h - 1, k)) * w + x];
    }
    for (let y = 0; y < h; y++) {
      const v = Math.max(0, Math.min(255, Math.round(acc / win)));
      const o = (y * w + x) * 4;
      out[o] = v;
      out[o + 1] = v;
      out[o + 2] = v;
      out[o + 3] = 255;
      const outY = Math.max(0, y - radius);
      const inY = Math.min(h - 1, y + radius + 1);
      acc += tmp[inY * w + x] - tmp[outY * w + x];
    }
  }

  return { data: out, width: w, height: h };
}

/** Multi-scale denoised QR finder detector: handles 12MP phone shots where QR is 25~100% of frame + high-ISO noise */
function detectQrRobust(img: RawImage): { qr: NonNullable<ReturnType<typeof jsQR>>; scale: number } | null {
  const longest = Math.max(img.width, img.height);

  // Pass 1: Area-averaged ~1150px copy (keeps small QRs inside 12MP photos >= 5px/module while cancelling pixel noise)
  if (longest > 1200) {
    const { scaled, scale } = downscaleAreaAverage(img, 1150);
    const q1 = jsQR(scaled.data, scaled.width, scaled.height, { inversionAttempts: 'dontInvert' });
    if (q1) return { qr: q1, scale };

    // Pass 2: 3x3 box denoise on the ~1150px copy
    const den1 = boxDenoiseCopy(scaled, 1);
    const q2 = jsQR(den1.data, den1.width, den1.height, { inversionAttempts: 'dontInvert' });
    if (q2) return { qr: q2, scale };
  }

  // Pass 3: Area-averaged ~780px copy (fast + strong noise averaging when QR fills most of frame)
  if (longest > 820) {
    const { scaled, scale } = downscaleAreaAverage(img, 780);
    const q3 = jsQR(scaled.data, scaled.width, scaled.height, { inversionAttempts: 'dontInvert' });
    if (q3) return { qr: q3, scale };

    const den3 = boxDenoiseCopy(scaled, 1);
    const q4 = jsQR(den3.data, den3.width, den3.height, { inversionAttempts: 'dontInvert' });
    if (q4) return { qr: q4, scale };
  }

  // Pass 4: Direct detection on original size (great for crisp uploads or small distant QRs)
  const qDirect = jsQR(img.data, img.width, img.height, { inversionAttempts: 'dontInvert' });
  if (qDirect) return { qr: qDirect, scale: 1 };

  // Pass 5: 3x3 denoised original / 1500px copy (distant QR with ISO noise)
  const { scaled: sHi, scale: scaleHi } = downscaleAreaAverage(img, 1500);
  const denHi = boxDenoiseCopy(sHi, 1);
  const qHi = jsQR(denHi.data, denHi.width, denHi.height, { inversionAttempts: 'attemptBoth' });
  if (qHi) return { qr: qHi, scale: scaleHi };

  // Pass 6: 5x5 denoised ~680px copy (extreme ISO noise / high-res blurred close-up)
  const { scaled: sLo, scale: scaleLo } = downscaleAreaAverage(img, 680);
  const denLo = boxDenoiseCopy(sLo, 2);
  const qLo = jsQR(denLo.data, denLo.width, denLo.height, { inversionAttempts: 'attemptBoth' });
  if (qLo) return { qr: qLo, scale: scaleLo };

  return null;
}

/** Unwarps the QR region using canonical-to-source Homography H into a crisp flat RawImage */
function unwarpQrWithHomography(
  srcImg: RawImage,
  H_canonToSrc: Float64Array,
  gridSize: number,
  cellPx: number,
  marginCells: number
): RawImage {
  const totalCells = gridSize + marginCells * 2;
  const outW = totalCells * cellPx;
  const outH = outW;
  const out = new Uint8ClampedArray(outW * outH * 4);

  const src = srcImg.data;
  const sw = srcImg.width;
  const sh = srcImg.height;
  const invCell = 1 / cellPx;

  const h0 = H_canonToSrc[0];
  const h1 = H_canonToSrc[1];
  const h2 = H_canonToSrc[2];
  const h3 = H_canonToSrc[3];
  const h4 = H_canonToSrc[4];
  const h5 = H_canonToSrc[5];
  const h6 = H_canonToSrc[6];
  const h7 = H_canonToSrc[7];
  const h8 = H_canonToSrc[8];

  for (let py = 0; py < outH; py++) {
    const my = (py + 0.5) * invCell - marginCells;
    const rowBaseX = h1 * my + h2;
    const rowBaseY = h4 * my + h5;
    const rowBaseW = h7 * my + h8;

    for (let px = 0; px < outW; px++) {
      const mx = (px + 0.5) * invCell - marginCells;
      const w = h6 * mx + rowBaseW;
      const invW = 1 / w;
      const sx = (h0 * mx + rowBaseX) * invW;
      const sy = (h3 * mx + rowBaseY) * invW;
      const dstIdx = (py * outW + px) * 4;

      if (sx < 0 || sy < 0 || sx >= sw - 1 || sy >= sh - 1) {
        out[dstIdx] = 255;
        out[dstIdx + 1] = 255;
        out[dstIdx + 2] = 255;
        out[dstIdx + 3] = 255;
        continue;
      }

      const x0 = sx | 0;
      const y0 = sy | 0;
      const fx = sx - x0;
      const fy = sy - y0;

      const i00 = (y0 * sw + x0) * 4;
      const i10 = i00 + 4;
      const i01 = i00 + sw * 4;
      const i11 = i01 + 4;

      const w00 = (1 - fx) * (1 - fy);
      const w10 = fx * (1 - fy);
      const w01 = (1 - fx) * fy;
      const w11 = fx * fy;

      out[dstIdx] = (src[i00] * w00 + src[i10] * w10 + src[i01] * w01 + src[i11] * w11 + 0.5) | 0;
      out[dstIdx + 1] =
        (src[i00 + 1] * w00 + src[i10 + 1] * w10 + src[i01 + 1] * w01 + src[i11 + 1] * w11 + 0.5) | 0;
      out[dstIdx + 2] =
        (src[i00 + 2] * w00 + src[i10 + 2] * w10 + src[i01 + 2] * w01 + src[i11 + 2] * w11 + 0.5) | 0;
      out[dstIdx + 3] = 255;
    }
  }

  return { data: out, width: outW, height: outH };
}

function toGrayscale(img: RawImage): Float32Array {
  const n = img.width * img.height;
  const gray = new Float32Array(n);
  const d = img.data;
  for (let i = 0; i < n; i++) {
    const o = i * 4;
    gray[i] = 0.299 * d[o] + 0.587 * d[o + 1] + 0.114 * d[o + 2];
  }
  return gray;
}

/**
 * Refines an anchor center (finder 3x3 dark core or alignment 1x1 dark dot) by sampling ONLY a tiny
 * local patch around `(expectedMx, expectedMy)` directly through `H_canonToSrc`!
 * ~50x faster than unwarping the entire QR image during anchor refinement!
 */
function measureAnchorOffsetDirect(
  srcImg: RawImage,
  H_canonToSrc: Float64Array,
  expectedMx: number,
  expectedMy: number,
  boxRadiusModules: number,
  maxShiftModules: number
): { dx: number; dy: number } {
  const step = 0.12; // ~8 samples per module
  const pad = boxRadiusModules + 0.9;
  const sw = srcImg.width;
  const sh = srcImg.height;
  const d = srcImg.data;

  const sampleLum = (mx: number, my: number): number => {
    const w = H_canonToSrc[6] * mx + H_canonToSrc[7] * my + H_canonToSrc[8];
    const sx = (H_canonToSrc[0] * mx + H_canonToSrc[1] * my + H_canonToSrc[2]) / w;
    const sy = (H_canonToSrc[3] * mx + H_canonToSrc[4] * my + H_canonToSrc[5]) / w;
    if (sx < 0 || sy < 0 || sx >= sw - 1 || sy >= sh - 1) return 255;
    const x0 = sx | 0;
    const y0 = sy | 0;
    const fx = sx - x0;
    const fy = sy - y0;
    const i00 = (y0 * sw + x0) * 4;
    const i10 = i00 + 4;
    const i01 = i00 + sw * 4;
    const i11 = i01 + 4;
    const r =
      d[i00] * (1 - fx) * (1 - fy) +
      d[i10] * fx * (1 - fy) +
      d[i01] * (1 - fx) * fy +
      d[i11] * fx * fy;
    const g =
      d[i00 + 1] * (1 - fx) * (1 - fy) +
      d[i10 + 1] * fx * (1 - fy) +
      d[i01 + 1] * (1 - fx) * fy +
      d[i11 + 1] * fx * fy;
    const b =
      d[i00 + 2] * (1 - fx) * (1 - fy) +
      d[i10 + 2] * fx * (1 - fy) +
      d[i01 + 2] * (1 - fx) * fy +
      d[i11 + 2] * fx * fy;
    return 0.299 * r + 0.587 * g + 0.114 * b;
  };

  let minL = 255;
  let maxL = 0;
  for (let dy = -pad; dy <= pad; dy += 0.28) {
    for (let dx = -pad; dx <= pad; dx += 0.28) {
      const v = sampleLum(expectedMx + dx, expectedMy + dy);
      if (v < minL) minL = v;
      if (v > maxL) maxL = v;
    }
  }
  if (maxL - minL < 25) return { dx: 0, dy: 0 };

  const thresh = minL + 0.45 * (maxL - minL);
  let sumW = 0;
  let sumDx = 0;
  let sumDy = 0;
  for (let dy = -boxRadiusModules; dy <= boxRadiusModules; dy += step) {
    for (let dx = -boxRadiusModules; dx <= boxRadiusModules; dx += step) {
      const v = sampleLum(expectedMx + dx, expectedMy + dy);
      if (v < thresh) {
        const w = thresh - v;
        sumW += w;
        sumDx += w * dx;
        sumDy += w * dy;
      }
    }
  }

  if (sumW < 1e-3) return { dx: 0, dy: 0 };
  const ox = sumDx / sumW;
  const oy = sumDy / sumW;
  return {
    dx: Math.max(-maxShiftModules, Math.min(maxShiftModules, ox)),
    dy: Math.max(-maxShiftModules, Math.min(maxShiftModules, oy)),
  };
}

/** Samples average luminance inside the center core of module (row, col) in the unwarped image */
function sampleCellCenterLuminance(
  gray: Float32Array,
  imgW: number,
  row: number,
  col: number,
  cellPx: number,
  marginCells: number
): number {
  const x0 = Math.floor((col + marginCells) * cellPx);
  const y0 = Math.floor((row + marginCells) * cellPx);
  const start = Math.floor(cellPx * 0.28);
  const end = Math.ceil(cellPx * 0.72);
  let sum = 0;
  let cnt = 0;
  for (let dy = start; dy < end; dy++) {
    const rOff = (y0 + dy) * imgW + x0;
    for (let dx = start; dx < end; dx++) {
      sum += gray[rOff + dx];
      cnt++;
    }
  }
  return cnt > 0 ? sum / cnt : 255;
}

/** Local adaptive black/white threshold around module (row, col) using surrounding 7x7 module window */
function estimateLocalDarkThreshold(
  centerLums: Float32Array,
  gridSize: number,
  row: number,
  col: number
): number {
  const r0 = Math.max(0, row - 4);
  const r1 = Math.min(gridSize - 1, row + 4);
  const c0 = Math.max(0, col - 4);
  const c1 = Math.min(gridSize - 1, col + 4);
  let lo = 255;
  let hi = 0;
  for (let r = r0; r <= r1; r++) {
    const off = r * gridSize;
    for (let c = c0; c <= c1; c++) {
      const v = centerLums[off + c];
      if (v < lo) lo = v;
      if (v > hi) hi = v;
    }
  }
  return lo + 0.54 * (hi - lo);
}

/** Reads both ISO/IEC 18004 Format Info copies (15-bit BCH(15,5)) from the unwarped QR grid */
function readFormatInfoFromUnwarped(
  centerLums: Float32Array,
  gridSize: number
): { qrEcc: QrEccLevel; maskPattern: number; distance: number } | null {
  const isDarkBit = (r: number, c: number): number => {
    const thresh = estimateLocalDarkThreshold(centerLums, gridSize, r, c);
    return centerLums[r * gridSize + c] < thresh ? 1 : 0;
  };

  // Copy 1: around top-left finder (bit 14 -> bit 0)
  const copy1Coords: [number, number][] = [
    [8, 0],
    [8, 1],
    [8, 2],
    [8, 3],
    [8, 4],
    [8, 5],
    [8, 7],
    [8, 8],
    [7, 8],
    [5, 8],
    [4, 8],
    [3, 8],
    [2, 8],
    [1, 8],
    [0, 8],
  ];

  // Copy 2: bottom-left col 8 + top-right row 8 (bit 14 -> bit 0)
  const copy2Coords: [number, number][] = [
    [gridSize - 1, 8],
    [gridSize - 2, 8],
    [gridSize - 3, 8],
    [gridSize - 4, 8],
    [gridSize - 5, 8],
    [gridSize - 6, 8],
    [gridSize - 7, 8],
    [8, gridSize - 8],
    [8, gridSize - 7],
    [8, gridSize - 6],
    [8, gridSize - 5],
    [8, gridSize - 4],
    [8, gridSize - 3],
    [8, gridSize - 2],
    [8, gridSize - 1],
  ];

  let code1 = 0;
  for (const [r, c] of copy1Coords) code1 = (code1 << 1) | isDarkBit(r, c);
  let code2 = 0;
  for (const [r, c] of copy2Coords) code2 = (code2 << 1) | isDarkBit(r, c);

  const d1 = decodeQrFormatInfo(code1);
  const d2 = decodeQrFormatInfo(code2);
  if (d1 && d2) return d1.distance <= d2.distance ? d1 : d2;
  return d1 ?? d2;
}

/**
 * Resolves the exact list of dark non-function data module coordinates in row-major order.
 * First attempts Zero Bit-Slip Canonical Matrix Sync via QRCode.create(decodedUrl, version, ecc, mask).
 * Falls back to observed local adaptive binarization if a non-standard QR encoder was used.
 */
function resolveDarkDataCoords(
  decodedUrl: string,
  version: number,
  gridSize: number,
  centerLums: Float32Array
): { coords: { row: number; col: number }[]; usedExactMatrixSync: boolean } {
  const functionMask = getQrFunctionMask(version);

  // Build observed darkness array for verification & fallback
  const observedDark = new Uint8Array(gridSize * gridSize);
  for (let r = 0; r < gridSize; r++) {
    for (let c = 0; c < gridSize; c++) {
      const thresh = estimateLocalDarkThreshold(centerLums, gridSize, r, c);
      observedDark[r * gridSize + c] = centerLums[r * gridSize + c] < thresh ? 1 : 0;
    }
  }

  const fmt = readFormatInfoFromUnwarped(centerLums, gridSize);
  if (fmt) {
    try {
      const qr = QRCode.create(decodedUrl, {
        version,
        errorCorrectionLevel: fmt.qrEcc,
        maskPattern: fmt.maskPattern as 0 | 1 | 2 | 3 | 4 | 5 | 6 | 7,
      });

      if (qr.modules.size === gridSize) {
        let matches = 0;
        let dataTotal = 0;
        const coords: { row: number; col: number }[] = [];

        for (let r = 0; r < gridSize; r++) {
          for (let c = 0; c < gridSize; c++) {
            const idx = r * gridSize + c;
            if (functionMask[idx] === 1) continue;
            dataTotal++;
            const expected = qr.modules.get(r, c) ? 1 : 0;
            if (expected === observedDark[idx]) matches++;
            if (expected === 1) coords.push({ row: r, col: c });
          }
        }

        if (dataTotal > 0 && matches / dataTotal >= 0.9) {
          return { coords, usedExactMatrixSync: true };
        }
      }
    } catch {
      // Fall through to observed dark cells
    }
  }

  // Fallback: observed adaptive dark data cells
  const fallbackCoords: { row: number; col: number }[] = [];
  for (let r = 0; r < gridSize; r++) {
    for (let c = 0; c < gridSize; c++) {
      const idx = r * gridSize + c;
      if (functionMask[idx] === 0 && observedDark[idx] === 1) {
        fallbackCoords.push({ row: r, col: c });
      }
    }
  }
  return { coords: fallbackCoords, usedExactMatrixSync: false };
}

/**
 * Demodulates ellipse orientation inside a single unwarped dark data module using
 * translation-invariant 2nd-order central moments:
 *   r = 2 * mu11 / (mu20 + mu02 + eps) in [-1, +1]
 *   r < 0  -> '/' (bit 0)
 *   r >= 0 -> '\' (bit 1)
 */
function demodulateSingleEllipse(
  gray: Float32Array,
  imgW: number,
  imgH: number,
  row: number,
  col: number,
  cellPx: number,
  marginCells: number
): { bit: 0 | 1; score: number; confidence: number } {
  const x0 = Math.round((col + marginCells) * cellPx);
  const y0 = Math.round((row + marginCells) * cellPx);

  // Measure local white/black levels over a slightly expanded 1.35x cell window
  const pad = Math.max(2, Math.round(cellPx * 0.22));
  const nx0 = Math.max(0, x0 - pad);
  const ny0 = Math.max(0, y0 - pad);
  const nx1 = Math.min(imgW - 1, x0 + cellPx + pad);
  const ny1 = Math.min(imgH - 1, y0 + cellPx + pad);

  let hi = 0;
  let lo = 255;
  for (let y = ny0; y <= ny1; y += 2) {
    const rOff = y * imgW;
    for (let x = nx0; x <= nx1; x += 2) {
      const v = gray[rOff + x];
      if (v > hi) hi = v;
      if (v < lo) lo = v;
    }
  }

  const contrast = Math.max(12, hi - lo);
  const cutoff = lo + 0.56 * contrast;

  // Inner [guard .. cellPx - guard] excludes neighboring cell blur bleed while keeping 100% of our ellipse!
  const guard = Math.max(1, Math.floor(cellPx * 0.08));
  const iStart = guard;
  const iEnd = cellPx - guard;

  // Pass 1: ink-weighted centroid (translation invariance!)
  let sumW = 0;
  let sumX = 0;
  let sumY = 0;
  const half = cellPx * 0.5;

  for (let dy = iStart; dy < iEnd; dy++) {
    const py = y0 + dy;
    if (py < 0 || py >= imgH) continue;
    const rOff = py * imgW;
    for (let dx = iStart; dx < iEnd; dx++) {
      const px = x0 + dx;
      if (px < 0 || px >= imgW) continue;
      const v = gray[rOff + px];
      if (v < cutoff) {
        const norm = (cutoff - v) / (cutoff - lo + 4);
        const w = norm * Math.sqrt(norm); // emphasizes solid ellipse core over blur fringes
        sumW += w;
        sumX += w * (dx + 0.5);
        sumY += w * (dy + 0.5);
      }
    }
  }

  if (sumW < 1e-4) {
    return { bit: 0, score: 0, confidence: 0 };
  }

  // Clamp centroid drift within +-0.26 cell of center so corner noise can't pull moments off-center
  const maxDrift = cellPx * 0.26;
  const cx = Math.max(half - maxDrift, Math.min(half + maxDrift, sumX / sumW));
  const cy = Math.max(half - maxDrift, Math.min(half + maxDrift, sumY / sumW));

  // Pass 2: 2nd-order central moments around (cx, cy)
  let mu20 = 0;
  let mu02 = 0;
  let mu11 = 0;

  for (let dy = iStart; dy < iEnd; dy++) {
    const py = y0 + dy;
    if (py < 0 || py >= imgH) continue;
    const rOff = py * imgW;
    const ry = dy + 0.5 - cy;
    for (let dx = iStart; dx < iEnd; dx++) {
      const px = x0 + dx;
      if (px < 0 || px >= imgW) continue;
      const v = gray[rOff + px];
      if (v < cutoff) {
        const norm = (cutoff - v) / (cutoff - lo + 4);
        const w = norm * Math.sqrt(norm);
        const rx = dx + 0.5 - cx;
        mu20 += w * rx * rx;
        mu02 += w * ry * ry;
        mu11 += w * rx * ry;
      }
    }
  }

  const denom = mu20 + mu02;
  const score = denom > 1e-6 ? Math.max(-1, Math.min(1, (2 * mu11) / denom)) : 0;
  const bit: 0 | 1 = score >= 0 ? 1 : 0;
  return { bit, score, confidence: Math.abs(score) };
}

/**
 * Full end-to-end SDMQR verifier from any RawImage (camera frame, 12MP still photo, or PNG upload).
 */
export async function verifySdmqrImage(
  img: RawImage,
  trustedPublicKeyHex: string
): Promise<VerifyResult> {
  const t0 = performance.now();

  let expectedKeyId: number | undefined;
  try {
    const pubBytes = hexToBytes(trustedPublicKeyHex);
    if (pubBytes.length === 32) expectedKeyId = pubBytes[0];
  } catch {
    expectedKeyId = undefined;
  }

  // 1. Run multi-scale denoised jsQR detector (preserves sharp full-res `img` for unwarp & ellipse moments!)
  const detected = detectQrRobust(img);
  const qrFound = detected?.qr ?? null;
  const detScale = detected?.scale ?? 1;

  if (!qrFound) {
    return {
      ok: false,
      status: 'QR_NOT_FOUND',
      summary: 'QR코드를 찾지 못했습니다',
      detail: '화면이나 인쇄물의 QR코드가 선명하게 보이도록 거리를 12~20 cm로 맞춰 다시 촬영해주세요.',
      signatureValid: false,
      keyIdMatched: false,
      prefixErrorsCorrected: 0,
      hammingBlocksTotal: 0,
      hammingErrorsCorrected: 0,
      doubleErrorsDetected: 0,
      meanOrientationConfidence: 0,
      usedExactMatrixSync: false,
      decodeMs: performance.now() - t0,
    };
  }

  const decodedUrl = qrFound.data;
  const version = qrFound.version;
  const gridSize = version * 4 + 17;
  const invScale = 1 / detScale;

  // Map 4 reference points from jsQR back to full-resolution source image coordinates
  const alignCenter = getBottomRightAlignmentCenter(version);
  const canonAnchors: [Point2D, Point2D, Point2D, Point2D] = [
    { x: 3.5, y: 3.5 },
    { x: gridSize - 3.5, y: 3.5 },
    { x: 3.5, y: gridSize - 3.5 },
    { x: alignCenter, y: alignCenter },
  ];

  const tlF = qrFound.location.topLeftFinderPattern;
  const trF = qrFound.location.topRightFinderPattern;
  const blF = qrFound.location.bottomLeftFinderPattern;
  const brAlign = qrFound.location.bottomRightAlignmentPattern ?? {
    x:
      tlF.x +
      ((trF.x - tlF.x) * (alignCenter - 3.5)) / (gridSize - 7) +
      ((blF.x - tlF.x) * (alignCenter - 3.5)) / (gridSize - 7),
    y:
      tlF.y +
      ((trF.y - tlF.y) * (alignCenter - 3.5)) / (gridSize - 7) +
      ((blF.y - tlF.y) * (alignCenter - 3.5)) / (gridSize - 7),
  };

  let srcAnchors: [Point2D, Point2D, Point2D, Point2D] = [
    { x: tlF.x * invScale, y: tlF.y * invScale },
    { x: trF.x * invScale, y: trF.y * invScale },
    { x: blF.x * invScale, y: blF.y * invScale },
    { x: brAlign.x * invScale, y: brAlign.y * invScale },
  ];

  // 2. Iterative Homography + sub-pixel dark-core anchor refinement
  const cellPx = 22;
  const marginCells = 2;
  let H = computeHomography(canonAnchors, srcAnchors);
  if (!H) {
    return {
      ok: false,
      status: 'DECODE_ERROR',
      summary: '호모그래피 투시 보정 실패',
      detail: 'QR코드의 네 기준점이 심하게 왜곡되어 정면으로 펼 수 없습니다.',
      decodedUrl,
      qrVersion: version,
      gridSize,
      signatureValid: false,
      keyIdMatched: false,
      prefixErrorsCorrected: 0,
      hammingBlocksTotal: 0,
      hammingErrorsCorrected: 0,
      doubleErrorsDetected: 0,
      meanOrientationConfidence: 0,
      usedExactMatrixSync: false,
      decodeMs: performance.now() - t0,
    };
  }

  // Three direct local refinement passes converge anchor alignment to < 0.04 module before a SINGLE unwarp!
  for (let pass = 0; pass < 3; pass++) {
    const offsets = [
      measureAnchorOffsetDirect(img, H, canonAnchors[0].x, canonAnchors[0].y, 1.55, 0.85),
      measureAnchorOffsetDirect(img, H, canonAnchors[1].x, canonAnchors[1].y, 1.55, 0.85),
      measureAnchorOffsetDirect(img, H, canonAnchors[2].x, canonAnchors[2].y, 1.55, 0.85),
      version >= 2
        ? measureAnchorOffsetDirect(img, H, canonAnchors[3].x, canonAnchors[3].y, 0.9, 0.85)
        : { dx: 0, dy: 0 },
    ];

    const maxShift = Math.max(...offsets.map((o) => Math.hypot(o.dx, o.dy)));
    if (maxShift < 0.03) break;

    const refinedSrc: [Point2D, Point2D, Point2D, Point2D] = [
      applyHomography(H, canonAnchors[0].x + offsets[0].dx, canonAnchors[0].y + offsets[0].dy),
      applyHomography(H, canonAnchors[1].x + offsets[1].dx, canonAnchors[1].y + offsets[1].dy),
      applyHomography(H, canonAnchors[2].x + offsets[2].dx, canonAnchors[2].y + offsets[2].dy),
      applyHomography(H, canonAnchors[3].x + offsets[3].dx, canonAnchors[3].y + offsets[3].dy),
    ];
    const Hnext = computeHomography(canonAnchors, refinedSrc);
    if (!Hnext) break;
    H = Hnext;
  }

  const unwarped = unwarpQrWithHomography(img, H, gridSize, cellPx, marginCells);
  const gray = toGrayscale(unwarped);

  // Outer 4 QR corners in source image coords for visual overlay HUD
  const corners: [Point2D, Point2D, Point2D, Point2D] = [
    applyHomography(H, 0, 0),
    applyHomography(H, gridSize, 0),
    applyHomography(H, gridSize, gridSize),
    applyHomography(H, 0, gridSize),
  ];

  // 3. Measure center luminance of every module -> sync exact dark data coordinates
  const centerLums = new Float32Array(gridSize * gridSize);
  for (let r = 0; r < gridSize; r++) {
    const off = r * gridSize;
    for (let c = 0; c < gridSize; c++) {
      centerLums[off + c] = sampleCellCenterLuminance(gray, unwarped.width, r, c, cellPx, marginCells);
    }
  }

  const { coords: darkDataCoords, usedExactMatrixSync } = resolveDarkDataCoords(
    decodedUrl,
    version,
    gridSize,
    centerLums
  );

  // 4. Demodulate ellipse orientation across all dark data modules
  const rawBits = new Uint8Array(darkDataCoords.length);
  const softScores = new Float32Array(darkDataCoords.length);
  const orientationSamples: OrientationSample[] = new Array(darkDataCoords.length);
  let confSum = 0;

  for (let i = 0; i < darkDataCoords.length; i++) {
    const { row, col } = darkDataCoords[i];
    const res = demodulateSingleEllipse(
      gray,
      unwarped.width,
      unwarped.height,
      row,
      col,
      cellPx,
      marginCells
    );
    rawBits[i] = res.bit;
    softScores[i] = res.score;
    confSum += res.confidence;
    orientationSamples[i] = {
      row,
      col,
      streamIndex: i,
      bit: res.bit,
      score: res.score,
      confidence: res.confidence,
    };
  }

  const meanOrientationConfidence =
    darkDataCoords.length > 0 ? confSum / darkDataCoords.length : 0;

  // 5. Decode 48-bit SECDED(8,4) secondary prefix
  const prefixRes =
    meanOrientationConfidence >= 0.12
      ? decodeSecondaryPrefix(rawBits)
      : ({ ok: false } as const);

  if (!prefixRes.ok) {
    return {
      ok: false,
      status: 'NO_SECONDARY_CHANNEL',
      summary: '보조 채널 미검출 (일반 QR이거나 초점 부족)',
      detail:
        meanOrientationConfidence < 0.12
          ? `타원 방향 신호가 약합니다 (평균 기울기 신호 ${(meanOrientationConfidence * 100).toFixed(1)}%). 보조 채널이 없는 일반 사각형 QR이거나 초점이 크게 흐려졌습니다.`
          : `타원 방향 프리픽스(SECDED 헤더)를 해독하지 못했습니다 (평균 기울기 신호 ${(meanOrientationConfidence * 100).toFixed(1)}%). 일반 QR이거나 촬영·인쇄 오류로 프리픽스가 손상되었습니다.`,
      decodedUrl,
      qrVersion: version,
      gridSize,
      expectedKeyId,
      signatureValid: false,
      keyIdMatched: false,
      prefixErrorsCorrected: 0,
      hammingBlocksTotal: 0,
      hammingErrorsCorrected: 0,
      doubleErrorsDetected: 0,
      meanOrientationConfidence,
      usedExactMatrixSync,
      decodeMs: performance.now() - t0,
      corners,
      unwarpedImage: unwarped,
      orientationSamples,
      rawBits,
      softScores,
    };
  }

  const { hammingMode, interleave, keyId: detectedKeyId } = prefixRes.prefix;
  const codedPayloadLen = getCodedBitLength(SIGNATURE_RAW_BITS, hammingMode);
  const keyIdMatched = expectedKeyId !== undefined && detectedKeyId === expectedKeyId;

  if (rawBits.length < PREFIX_CODED_BITS + codedPayloadLen) {
    return {
      ok: false,
      status: 'DECODE_ERROR',
      summary: '확인 실패 (보조 채널 비트 길이 부족)',
      detail: `필요 비트(${PREFIX_CODED_BITS + codedPayloadLen}b)보다 검출된 어두운 데이터 모듈(${rawBits.length}개)이 부족합니다. 프리픽스 오판독 또는 촬영 오류일 수 있습니다.`,
      decodedUrl,
      qrVersion: version,
      gridSize,
      detectedHammingMode: hammingMode,
      detectedInterleave: interleave,
      detectedKeyId,
      expectedKeyId,
      signatureValid: false,
      keyIdMatched,
      prefixErrorsCorrected: prefixRes.errorsCorrected,
      hammingBlocksTotal: 0,
      hammingErrorsCorrected: 0,
      doubleErrorsDetected: 0,
      meanOrientationConfidence,
      usedExactMatrixSync,
      decodeMs: performance.now() - t0,
      corners,
      unwarpedImage: unwarped,
      orientationSamples,
      rawBits,
      softScores,
    };
  }

  // 6. Decode Hamming-protected 512-bit Ed25519 signature
  const payloadBits = rawBits.subarray(PREFIX_CODED_BITS, PREFIX_CODED_BITS + codedPayloadLen);
  const payloadSoft = softScores.subarray(PREFIX_CODED_BITS, PREFIX_CODED_BITS + codedPayloadLen);
  const hammingOut = hammingDecodeBits(
    payloadBits,
    SIGNATURE_RAW_BITS,
    hammingMode,
    interleave,
    payloadSoft
  );

  const recoveredSigBytes = bitsToBytes(hammingOut.bits, 64);
  const recoveredSignatureHex = bytesToHex(recoveredSigBytes);

  // 7. Verify Ed25519 digital signature against trusted public key!
  const signatureValid = await verifyUrlEd25519(decodedUrl, recoveredSigBytes, trustedPublicKeyHex);

  if (signatureValid) {
    return {
      ok: true,
      status: 'AUTHENTIC',
      summary: '정품 서명 확인 완료',
      detail:
        hammingOut.errorsCorrected > 0
          ? `해밍 디코더 보정(보고 ${hammingOut.errorsCorrected}건) 후 신뢰 공개키 Ed25519 전자서명 검증을 통과했습니다.`
          : '타원 방향의 Ed25519 전자서명이 신뢰 공개키 및 QR 주소와 일치합니다.',
      decodedUrl,
      qrVersion: version,
      gridSize,
      detectedHammingMode: hammingMode,
      detectedInterleave: interleave,
      detectedKeyId,
      expectedKeyId,
      recoveredSignatureHex,
      signatureValid: true,
      keyIdMatched: true,
      prefixErrorsCorrected: prefixRes.errorsCorrected,
      hammingBlocksTotal: hammingOut.blocksTotal,
      hammingErrorsCorrected: hammingOut.errorsCorrected,
      doubleErrorsDetected: hammingOut.doubleErrorsDetected,
      meanOrientationConfidence,
      usedExactMatrixSync,
      decodeMs: performance.now() - t0,
      corners,
      unwarpedImage: unwarped,
      orientationSamples,
      rawBits,
      softScores,
    };
  }

  // 8. Honest failure classification (program cannot distinguish forgery from optical read errors)
  if (expectedKeyId !== undefined && detectedKeyId !== expectedKeyId) {
    return {
      ok: false,
      status: 'UNTRUSTED_KEY',
      summary: '확인 실패 (미등록 키 서명 또는 프리픽스 판독 오류)',
      detail: `감지된 KeyID(0x${detectedKeyId.toString(16).padStart(2, '0').toUpperCase()})가 신뢰 공개키(0x${expectedKeyId.toString(16).padStart(2, '0').toUpperCase()})와 다릅니다. 다른 개인키로 서명된 QR이거나, 촬영 오류로 프리픽스가 잘못 읽혔을 수 있습니다 (평균 기울기 신호 ${(meanOrientationConfidence * 100).toFixed(1)}%).`,
      decodedUrl,
      qrVersion: version,
      gridSize,
      detectedHammingMode: hammingMode,
      detectedInterleave: interleave,
      detectedKeyId,
      expectedKeyId,
      recoveredSignatureHex,
      signatureValid: false,
      keyIdMatched: false,
      prefixErrorsCorrected: prefixRes.errorsCorrected,
      hammingBlocksTotal: hammingOut.blocksTotal,
      hammingErrorsCorrected: hammingOut.errorsCorrected,
      doubleErrorsDetected: hammingOut.doubleErrorsDetected,
      meanOrientationConfidence,
      usedExactMatrixSync,
      decodeMs: performance.now() - t0,
      corners,
      unwarpedImage: unwarped,
      orientationSamples,
      rawBits,
      softScores,
    };
  }

  if (hammingOut.doubleErrorsDetected > 0) {
    return {
      ok: false,
      status: 'DECODE_ERROR',
      summary: '확인 실패 (가짜이거나 판독 오류 · SECDED 2비트 오류 검출)',
      detail: `SECDED(8,4)가 정정 불가능한 2비트 이상 오류를 ${hammingOut.doubleErrorsDetected}개 블록에서 검출했습니다. 초점 흐림·반사·인쇄 번짐 등 촬영 오류이거나 손상된 QR일 수 있습니다 (평균 기울기 신호 ${(meanOrientationConfidence * 100).toFixed(1)}%).`,
      decodedUrl,
      qrVersion: version,
      gridSize,
      detectedHammingMode: hammingMode,
      detectedInterleave: interleave,
      detectedKeyId,
      expectedKeyId,
      recoveredSignatureHex,
      signatureValid: false,
      keyIdMatched,
      prefixErrorsCorrected: prefixRes.errorsCorrected,
      hammingBlocksTotal: hammingOut.blocksTotal,
      hammingErrorsCorrected: hammingOut.errorsCorrected,
      doubleErrorsDetected: hammingOut.doubleErrorsDetected,
      meanOrientationConfidence,
      usedExactMatrixSync,
      decodeMs: performance.now() - t0,
      corners,
      unwarpedImage: unwarped,
      orientationSamples,
      rawBits,
      softScores,
    };
  }

  return {
    ok: false,
    status: 'SIGNATURE_MISMATCH',
    summary: '확인 실패 (가짜 QR이거나 촬영·판독 오류)',
    detail: `QR 주소와 타원 방향 서명이 일치하지 않습니다. 주소 변조·서명 위조 QR이거나, 초점 흐림·조명 반사 등으로 해밍 오류정정 한계를 넘어 판독 오류가 발생했을 수 있습니다 (평균 기울기 신호 ${(meanOrientationConfidence * 100).toFixed(1)}%, 디코더 보정 보고 ${hammingOut.errorsCorrected}건).`,
    decodedUrl,
    qrVersion: version,
    gridSize,
    detectedHammingMode: hammingMode,
    detectedInterleave: interleave,
    detectedKeyId,
    expectedKeyId,
    recoveredSignatureHex,
    signatureValid: false,
    keyIdMatched,
    prefixErrorsCorrected: prefixRes.errorsCorrected,
    hammingBlocksTotal: hammingOut.blocksTotal,
    hammingErrorsCorrected: hammingOut.errorsCorrected,
    doubleErrorsDetected: hammingOut.doubleErrorsDetected,
    meanOrientationConfidence,
    usedExactMatrixSync,
    decodeMs: performance.now() - t0,
    corners,
    unwarpedImage: unwarped,
    orientationSamples,
    rawBits,
    softScores,
  };
}

/**
 * Compares raw demodulated ellipse bits from a photographed/scanned VerifyResult against the exact
 * known ground-truth embedded bits of an authentic SDMQR for `(url, hammingMode, interleave, privateKeyHex)`.
 *
 * Unlike `hammingErrorsCorrected` (which is only the decoder's syndrome report and can count miscorrections
 * or repetition disagreements), this measures TRUE physical raw bit errors and true BER (%)!
 */
export async function compareVerifyResultWithGroundTruth(
  result: VerifyResult,
  officialPrivateKeyHex: string,
  override?: {
    url?: string;
    hammingMode?: HammingMode;
    interleave?: boolean;
  }
): Promise<GroundTruthComparison | null> {
  if (!result.rawBits || !result.softScores) return null;

  const url = (override?.url ?? result.decodedUrl ?? '').trim();
  const hammingMode = override?.hammingMode ?? result.detectedHammingMode;
  const interleave = override?.interleave ?? result.detectedInterleave ?? true;
  if (!url || !hammingMode) return null;

  const { signature, keyId } = await signUrlEd25519(url, officialPrivateKeyHex);
  const expectedPrefix = encodeSecondaryPrefix({ hammingMode, interleave, keyId });
  const expectedPayload = hammingEncodeBits(bytesToBits(signature), hammingMode, interleave);

  const totalExpected = expectedPrefix.length + expectedPayload.length;
  const comparedBits = Math.min(result.rawBits.length, totalExpected);
  if (comparedBits < PREFIX_CODED_BITS) return null;

  const expectedAll = new Uint8Array(totalExpected);
  expectedAll.set(expectedPrefix, 0);
  expectedAll.set(expectedPayload, expectedPrefix.length);

  const measuredErrorMask = new Uint8Array(comparedBits);
  const alignedMargins = new Float32Array(comparedBits);

  let prefixBitErrors = 0;
  let payloadBitErrors = 0;

  for (let i = 0; i < comparedBits; i++) {
    const exp = expectedAll[i];
    const obs = result.rawBits[i];
    const isErr = exp !== obs ? 1 : 0;
    measuredErrorMask[i] = isErr;
    // Polarity-aligned signed margin: >0 means observed score had correct sign, <0 means flipped
    alignedMargins[i] = exp === 1 ? result.softScores[i] : -result.softScores[i];
    if (isErr) {
      if (i < PREFIX_CODED_BITS) prefixBitErrors++;
      else payloadBitErrors++;
    }
  }

  // Exact per-block error histogram on the de-interleaved payload codewords
  const info = HAMMING_MODES[hammingMode];
  const blockCount = Math.ceil(SIGNATURE_RAW_BITS / info.k);
  let blocksWith0Err = 0;
  let blocksWith1Err = 0;
  let blocksWith2PlusErr = 0;

  if (comparedBits >= totalExpected) {
    for (let b = 0; b < blockCount; b++) {
      let blockErrs = 0;
      for (let pos = 0; pos < info.n; pos++) {
        const payloadIdx = interleave ? pos * blockCount + b : b * info.n + pos;
        if (measuredErrorMask[PREFIX_CODED_BITS + payloadIdx] === 1) {
          blockErrs++;
        }
      }
      if (blockErrs === 0) blocksWith0Err++;
      else if (blockErrs === 1) blocksWith1Err++;
      else blocksWith2PlusErr++;
    }
  }

  const totalRawBitErrors = prefixBitErrors + payloadBitErrors;
  const rawBerPct = Math.round((totalRawBitErrors / comparedBits) * 10000) / 100;

  return {
    comparedBits,
    prefixBitErrors,
    payloadBitErrors,
    totalRawBitErrors,
    rawBerPct,
    blocksWith0Err,
    blocksWith1Err,
    blocksWith2PlusErr,
    measuredErrorMask,
    alignedMargins,
  };
}
