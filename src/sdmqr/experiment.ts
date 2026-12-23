/**
 * SDMQR Optical Stress Simulator, Ground-Truth Real-Photo Replay, & Experiment Benchmarks
 *
 * Clearly distinguishes two types of evaluation:
 *  1. Real-Photo Single-Capture Replay (`evaluateAllHammingModesOnMeasuredErrors`):
 *     Takes the TRUE measured raw bit-error mask from an actual smartphone photograph
 *     and compares all 6 Hamming modes on that exact measured error channel!
 *  2. Transparent Optical Simulation (`runHammingComparisonBenchmark`, `runFourCaseAttackVerification`):
 *     Clearly labeled simulation with disclosed parameters (tilt, rotation, Gaussian blur, noise, streaks)
 *     for reproducible baseline comparison and software validation.
 */

import { signUrlEd25519, verifyUrlEd25519 } from './crypto';
import { generateFourAttackCases, generateSdmqr } from './encoder';
import {
  bitsToBytes,
  bytesToBits,
  HAMMING_MODE_LIST,
  hammingDecodeBits,
  hammingEncodeBits,
} from './hamming';
import { generateHostQrMatrix, PREFIX_CODED_BITS, SIGNATURE_RAW_BITS } from './qrLayout';
import { renderSdmqrToRawImage } from './renderer';
import { computeHomography, verifySdmqrImage } from './vision';
import type {
  AttackScenario,
  HammingMode,
  Point2D,
  RawImage,
  SinglePhotoHammingReplayRow,
  VerifyStatus,
} from './types';

export interface OpticalStressParams {
  /** Perspective corner jitter (fraction of image width, e.g. 0.03..0.05) */
  perspectiveTilt: number;
  /** In-plane rotation in degrees */
  rotationDeg: number;
  /** Separable Gaussian blur sigma in pixels */
  blurSigma: number;
  /** Additive sensor noise standard deviation (gray levels) */
  noiseStd: number;
  /** Diagonal uneven illumination contrast (0..0.45) */
  shadowStrength: number;
  /** Localized smudge / glare streak count inside data region */
  smudgeSpots?: number;
  /** Localized smudge streak radius in px */
  smudgeRadiusPx?: number;
  /** PRNG seed for deterministic reproducible runs */
  seed: number;
}

export type SimulationStressLevel = 'mild' | 'moderate' | 'harsh';

/** Explicitly disclosed simulation parameters so report readers know exact synthetic conditions */
export const SIMULATION_PRESETS: Record<
  SimulationStressLevel,
  {
    label: string;
    tilt: number;
    rot: number;
    blur: number;
    noise: number;
    shadow: number;
    spots: number;
    smudge: number;
    summary: string;
  }
> = {
  mild: {
    label: '약함',
    tilt: 0.025,
    rot: 7,
    blur: 0.85,
    noise: 10,
    shadow: 0.14,
    spots: 2,
    smudge: 6,
    summary: '기울기 2.5%, 회전 ±7°, 블러 σ=0.85px, 노이즈 σ=10, 얼룩 2개 (cell=12px)',
  },
  moderate: {
    label: '보통',
    tilt: 0.035,
    rot: 9,
    blur: 1.05,
    noise: 14,
    shadow: 0.18,
    spots: 5,
    smudge: 7,
    summary: '기울기 3.5%, 회전 ±9°, 블러 σ=1.05px, 노이즈 σ=14, 얼룩 5개 (cell=12px)',
  },
  harsh: {
    label: '가혹함',
    tilt: 0.045,
    rot: 12,
    blur: 1.25,
    noise: 18,
    shadow: 0.24,
    spots: 9,
    smudge: 8,
    summary: '기울기 4.5%, 회전 ±12°, 블러 σ=1.25px, 노이즈 σ=18, 얼룩 9개 (cell=12px)',
  },
};

function makeRng(seed: number): () => number {
  let s = (seed >>> 0) || 1;
  return () => {
    s ^= s << 13;
    s ^= s >>> 17;
    s ^= s << 5;
    return ((s >>> 0) & 0xffffffff) / 0x100000000;
  };
}

function gaussianBoxMuller(rng: () => number): number {
  const u1 = Math.max(1e-7, rng());
  const u2 = rng();
  return Math.sqrt(-2 * Math.log(u1)) * Math.cos(2 * Math.PI * u2);
}

function yieldToMainThread(): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, 0));
}

/** Applies synthetic optical degradations to a rendered SDMQR RawImage */
export function simulatePhonePhoto(src: RawImage, params: OpticalStressParams): RawImage {
  const rng = makeRng(params.seed);
  const sw = src.width;
  const sh = src.height;

  const pad = Math.round(Math.max(sw, sh) * 0.14);
  const outW = sw + pad * 2;
  const outH = sh + pad * 2;

  const cx = outW * 0.5;
  const cy = outH * 0.5;
  const rad = (params.rotationDeg * Math.PI) / 180;
  const cosR = Math.cos(rad);
  const sinR = Math.sin(rad);

  const rotatePt = (x: number, y: number): Point2D => {
    const dx = x - sw * 0.5;
    const dy = y - sh * 0.5;
    return {
      x: cx + dx * cosR - dy * sinR,
      y: cy + dx * sinR + dy * cosR,
    };
  };

  const tiltPx = params.perspectiveTilt * sw;
  const jitter = () => (rng() * 2 - 1) * tiltPx;

  const srcQuad: [Point2D, Point2D, Point2D, Point2D] = [
    { x: 0, y: 0 },
    { x: sw, y: 0 },
    { x: sw, y: sh },
    { x: 0, y: sh },
  ];

  const dstQuad: [Point2D, Point2D, Point2D, Point2D] = [
    rotatePt(0 + jitter(), 0 + jitter()),
    rotatePt(sw + jitter(), 0 + jitter()),
    rotatePt(sw + jitter(), sh + jitter()),
    rotatePt(0 + jitter(), sh + jitter()),
  ];

  const H_dstToSrc = computeHomography(dstQuad, srcQuad);
  const work = new Float32Array(outW * outH);
  work.fill(238);

  if (H_dstToSrc) {
    const d = src.data;
    for (let y = 0; y < outH; y++) {
      for (let x = 0; x < outW; x++) {
        const w = H_dstToSrc[6] * x + H_dstToSrc[7] * y + H_dstToSrc[8];
        const sx = (H_dstToSrc[0] * x + H_dstToSrc[1] * y + H_dstToSrc[2]) / w;
        const sy = (H_dstToSrc[3] * x + H_dstToSrc[4] * y + H_dstToSrc[5]) / w;

        if (sx < 0 || sy < 0 || sx >= sw - 1 || sy >= sh - 1) continue;
        const x0 = sx | 0;
        const y0 = sy | 0;
        const fx = sx - x0;
        const fy = sy - y0;

        const i00 = (y0 * sw + x0) * 4;
        const i10 = i00 + 4;
        const i01 = i00 + sw * 4;
        const i11 = i01 + 4;
        const lum =
          d[i00] * (1 - fx) * (1 - fy) +
          d[i10] * fx * (1 - fy) +
          d[i01] * (1 - fx) * fy +
          d[i11] * fx * fy;
        work[y * outW + x] = lum;
      }
    }
  }

  const spotCount =
    params.smudgeSpots ?? (params.smudgeRadiusPx && params.smudgeRadiusPx > 0 ? 1 : 0);
  if (spotCount > 0 && params.smudgeRadiusPx && params.smudgeRadiusPx > 0) {
    const radPx = params.smudgeRadiusPx;
    const rad2 = radPx * radPx;
    for (let s = 0; s < spotCount; s++) {
      const smX = cx + (rng() - 0.5) * sw * 0.46;
      const smY = cy + (rng() - 0.5) * sh * 0.46;
      const angle = (s % 2 === 0 ? 1 : -1) * (Math.PI / 4);
      const len = radPx * 1.4;
      const cosA = Math.cos(angle);
      const sinA = Math.sin(angle);
      const targetTone = s % 3 === 0 ? 245 : 22;
      const steps = Math.max(3, Math.ceil(len / 2));
      for (let st = -steps; st <= steps; st++) {
        const pxC = smX + (st / steps) * len * cosA;
        const pyC = smY + (st / steps) * len * sinA;
        const y0 = Math.max(0, Math.floor(pyC - radPx * 0.55));
        const y1 = Math.min(outH - 1, Math.ceil(pyC + radPx * 0.55));
        const x0 = Math.max(0, Math.floor(pxC - radPx * 0.55));
        const x1 = Math.min(outW - 1, Math.ceil(pxC + radPx * 0.55));
        for (let y = y0; y <= y1; y++) {
          for (let x = x0; x <= x1; x++) {
            const d2 = (x - pxC) * (x - pxC) + (y - pyC) * (y - pyC);
            if (d2 < rad2 * 0.32) {
              const idx = y * outW + x;
              work[idx] = work[idx] * 0.1 + targetTone * 0.9;
            }
          }
        }
      }
    }
  }

  let blurred: Float32Array = work;
  if (params.blurSigma > 0.15) {
    const r = Math.min(8, Math.ceil(params.blurSigma * 2.5));
    const kernel = new Float32Array(r * 2 + 1);
    let kSum = 0;
    for (let i = -r; i <= r; i++) {
      const v = Math.exp(-(i * i) / (2 * params.blurSigma * params.blurSigma));
      kernel[i + r] = v;
      kSum += v;
    }
    for (let i = 0; i < kernel.length; i++) kernel[i] /= kSum;

    const tmp = new Float32Array(outW * outH);
    for (let y = 0; y < outH; y++) {
      const row = y * outW;
      for (let x = 0; x < outW; x++) {
        let acc = 0;
        for (let k = -r; k <= r; k++) {
          const sx = Math.max(0, Math.min(outW - 1, x + k));
          acc += work[row + sx] * kernel[k + r];
        }
        tmp[row + x] = acc;
      }
    }

    const outBlur = new Float32Array(outW * outH);
    for (let y = 0; y < outH; y++) {
      const row = y * outW;
      for (let x = 0; x < outW; x++) {
        let acc = 0;
        for (let k = -r; k <= r; k++) {
          const sy = Math.max(0, Math.min(outH - 1, y + k));
          acc += tmp[sy * outW + x] * kernel[k + r];
        }
        outBlur[row + x] = acc;
      }
    }
    blurred = outBlur;
  }

  const outRgba = new Uint8ClampedArray(outW * outH * 4);
  for (let y = 0; y < outH; y++) {
    const ny = y / outH;
    const row = y * outW;
    for (let x = 0; x < outW; x++) {
      const nx = x / outW;
      const shade = 1 - params.shadowStrength * (0.55 * nx + 0.45 * ny);
      const noise = params.noiseStd > 0 ? gaussianBoxMuller(rng) * params.noiseStd : 0;
      const val = Math.max(0, Math.min(255, Math.round(blurred[row + x] * shade + noise)));
      const o = (row + x) * 4;
      outRgba[o] = val;
      outRgba[o + 1] = val;
      outRgba[o + 2] = val;
      outRgba[o + 3] = 255;
    }
  }

  return { data: outRgba, width: outW, height: outH };
}

/**
 * Evaluates all 6 Hamming modes on the TRUE measured bit-error mask captured from a single real
 * smartphone photograph!
 *
 * For each mode, applies `alignments` cyclic shifts of the real photo's `measuredErrorMask` &
 * `alignedMargins` directly onto a real Ed25519 signature encoded with that Hamming mode, then
 * decodes and verifies with Ed25519.
 */
export async function evaluateAllHammingModesOnMeasuredErrors(params: {
  url: string;
  privateKeyHex: string;
  publicKeyHex: string;
  measuredErrorMask: Uint8Array;
  alignedMargins: Float32Array;
  interleave?: boolean;
  alignments?: number;
}): Promise<SinglePhotoHammingReplayRow[]> {
  const {
    url,
    privateKeyHex,
    publicKeyHex,
    measuredErrorMask,
    alignedMargins,
    interleave = true,
    alignments = 100,
  } = params;

  const M = measuredErrorMask.length;
  if (M === 0) return [];

  const { signature } = await signUrlEd25519(url, privateKeyHex);
  const rawSigBits = bytesToBits(signature);
  const rows: SinglePhotoHammingReplayRow[] = [];

  for (const info of HAMMING_MODE_LIST) {
    await yieldToMainThread();
    const coded = hammingEncodeBits(rawSigBits, info.id, interleave);
    const L = coded.length;
    const host = generateHostQrMatrix(url, 'M', PREFIX_CODED_BITS + L);
    const directCoverage = M >= PREFIX_CODED_BITS + L;

    const testCount = Math.max(1, Math.min(alignments, M));
    let successCount = 0;
    let sumTrueErrs = 0;
    let sumDecReports = 0;
    let sumDed = 0;

    const rxBits = new Uint8Array(L);
    const rxSoft = new Float32Array(L);

    for (let a = 0; a < testCount; a++) {
      const startOff = Math.floor((a * M) / testCount);
      let trueErrs = 0;

      for (let i = 0; i < L; i++) {
        const srcIdx = (startOff + i) % M;
        const flip = measuredErrorMask[srcIdx];
        const bit = coded[i] ^ flip;
        rxBits[i] = bit;
        // Reconstruct observed signed score consistent with `coded[i]` and real measured margin
        const margin = alignedMargins[srcIdx];
        rxSoft[i] = coded[i] === 1 ? margin : -margin;
        if (flip) trueErrs++;
      }

      const dec = hammingDecodeBits(rxBits, SIGNATURE_RAW_BITS, info.id, interleave, rxSoft);
      const recBytes = bitsToBytes(dec.bits, 64);
      const valid = await verifyUrlEd25519(url, recBytes, publicKeyHex);
      if (valid) successCount++;
      sumTrueErrs += trueErrs;
      sumDecReports += dec.errorsCorrected;
      sumDed += dec.doubleErrorsDetected;
    }

    rows.push({
      mode: info.id,
      label: info.label,
      shortLabel: info.shortLabel,
      codeRatePct: Math.round(info.codeRate * 1000) / 10,
      requiredBits: PREFIX_CODED_BITS + L,
      qrVersion: host.version,
      gridSize: host.size,
      alignmentsTested: testCount,
      successCount,
      successRatePct: Math.round((successCount / testCount) * 1000) / 10,
      avgTrueBitErrors: Math.round((sumTrueErrs / testCount) * 10) / 10,
      avgDecoderReports: Math.round((sumDecReports / testCount) * 10) / 10,
      avgDoubleErrorsDetected: Math.round((sumDed / testCount) * 10) / 10,
      directCoverage,
    });
  }

  return rows;
}

export interface HammingBenchmarkRow {
  mode: HammingMode;
  label: string;
  shortLabel: string;
  codeRatePct: number;
  qrVersion: number;
  gridSize: number;
  usedBits: number;
  totalDarkModules: number;
  trials: number;
  successCount: number;
  successRatePct: number;
  /** True raw bit errors measured against code.embeddedBits BEFORE Hamming decoding */
  avgTrueRawBitErrors: number;
  /** True raw BER (%) before Hamming decoding */
  avgTrueRawBerPct: number;
  /** Decoder-reported syndrome / disagreement counts (NOT guaranteed to equal true bit errors) */
  avgDecoderReports: number;
  avgDoubleErrorsDetected: number;
  avgDecodeMs: number;
}

/**
 * Optical SIMULATION benchmark across all 6 Hamming modes.
 * Default trialsPerMode = 20 for tighter statistical variance; explicitly measures TRUE raw bit
 * errors against `code.embeddedBits` separately from decoder-reported corrections.
 */
export async function runHammingComparisonBenchmark(params: {
  url: string;
  privateKeyHex: string;
  publicKeyHex: string;
  trialsPerMode?: number;
  stressLevel?: SimulationStressLevel;
  onProgress?: (doneModes: number, totalModes: number, currentLabel: string) => void;
  onRowComplete?: (row: HammingBenchmarkRow, allSoFar: HammingBenchmarkRow[]) => void;
  shouldCancel?: () => boolean;
}): Promise<HammingBenchmarkRow[]> {
  const trials = params.trialsPerMode ?? 20;
  const level = params.stressLevel ?? 'moderate';
  const cfg = SIMULATION_PRESETS[level];

  const rows: HammingBenchmarkRow[] = [];

  for (let mIdx = 0; mIdx < HAMMING_MODE_LIST.length; mIdx++) {
    if (params.shouldCancel?.()) break;
    const info = HAMMING_MODE_LIST[mIdx];
    params.onProgress?.(mIdx, HAMMING_MODE_LIST.length, info.label);
    await yieldToMainThread();

    const code = await generateSdmqr({
      url: params.url,
      privateKeyHex: params.privateKeyHex,
      hammingMode: info.id,
      qrEcc: 'M',
      interleave: true,
    });

    const cleanImg = renderSdmqrToRawImage(code, { cellPx: 12, quietCells: 4 });

    let successCount = 0;
    let totalTrueErrs = 0;
    let trueErrSamples = 0;
    let totalDecReports = 0;
    let totalDed = 0;
    let totalMs = 0;

    for (let t = 0; t < trials; t++) {
      if (params.shouldCancel?.()) break;
      await yieldToMainThread();
      const degraded = simulatePhonePhoto(cleanImg, {
        perspectiveTilt: cfg.tilt,
        rotationDeg: (t % 2 === 0 ? 1 : -1) * (cfg.rot * (0.35 + 0.65 * ((t + 1) / trials))),
        blurSigma: cfg.blur + (t % 3) * 0.08,
        noiseStd: cfg.noise + (t % 3) * 2,
        shadowStrength: cfg.shadow,
        smudgeSpots: cfg.spots,
        smudgeRadiusPx: cfg.smudge,
        seed: 202600 + mIdx * 1000 + t * 29,
      });

      const res = await verifySdmqrImage(degraded, params.publicKeyHex);
      if (res.status === 'AUTHENTIC') successCount++;
      totalDecReports += res.hammingErrorsCorrected;
      totalDed += res.doubleErrorsDetected;
      totalMs += res.decodeMs;

      if (res.rawBits && res.rawBits.length >= code.embeddedBits.length) {
        let errs = 0;
        for (let i = 0; i < code.embeddedBits.length; i++) {
          if (res.rawBits[i] !== code.embeddedBits[i]) errs++;
        }
        totalTrueErrs += errs;
        trueErrSamples++;
      }
    }

    if (params.shouldCancel?.()) break;

    const avgTrueRawBitErrors =
      trueErrSamples > 0 ? Math.round((totalTrueErrs / trueErrSamples) * 10) / 10 : 0;
    const avgTrueRawBerPct =
      trueErrSamples > 0
        ? Math.round((totalTrueErrs / (trueErrSamples * code.embeddedBits.length)) * 10000) / 100
        : 0;

    const row: HammingBenchmarkRow = {
      mode: info.id,
      label: info.label,
      shortLabel: info.shortLabel,
      codeRatePct: Math.round(info.codeRate * 1000) / 10,
      qrVersion: code.qrVersion,
      gridSize: code.gridSize,
      usedBits: code.usedEllipseBits,
      totalDarkModules: code.totalDataDarkModules,
      trials,
      successCount,
      successRatePct: Math.round((successCount / trials) * 1000) / 10,
      avgTrueRawBitErrors,
      avgTrueRawBerPct,
      avgDecoderReports: Math.round((totalDecReports / trials) * 10) / 10,
      avgDoubleErrorsDetected: Math.round((totalDed / trials) * 10) / 10,
      avgDecodeMs: Math.round(totalMs / trials),
    };
    rows.push(row);
    params.onRowComplete?.(row, [...rows]);
  }

  params.onProgress?.(rows.length, HAMMING_MODE_LIST.length, '완료');
  return rows;
}

export interface FourCaseVerificationRow {
  scenario: AttackScenario | 'plain_qr';
  label: string;
  expectedDecision: 'PASS' | 'REJECT';
  actualStatus: VerifyStatus;
  decodedUrl: string;
  passedTest: boolean;
  decoderReports: number;
  doubleErrorsDetected: number;
  meanConfidencePct: number;
  summary: string;
}

/**
 * Optical SIMULATION verification on all 4 attack cases + 1 ordinary square QR control.
 */
export async function runFourCaseAttackVerification(params: {
  authenticUrl: string;
  phishingUrl: string;
  officialPrivateKeyHex: string;
  officialPublicKeyHex: string;
  attackerPrivateKeyHex: string;
  hammingMode: HammingMode;
  interleave?: boolean;
}): Promise<FourCaseVerificationRow[]> {
  const cases = await generateFourAttackCases({
    authenticUrl: params.authenticUrl,
    phishingUrl: params.phishingUrl,
    officialPrivateKeyHex: params.officialPrivateKeyHex,
    attackerPrivateKeyHex: params.attackerPrivateKeyHex,
    hammingMode: params.hammingMode,
    interleave: params.interleave ?? true,
  });

  const testItems: {
    scenario: AttackScenario | 'plain_qr';
    label: string;
    expectedDecision: 'PASS' | 'REJECT';
    img: RawImage;
  }[] = [
    {
      scenario: 'normal',
      label: '정상 QR (공식 URL + 공식 키)',
      expectedDecision: 'PASS',
      img: simulatePhonePhoto(renderSdmqrToRawImage(cases.normal, { cellPx: 14, quietCells: 4 }), {
        perspectiveTilt: 0.04,
        rotationDeg: 9,
        blurSigma: 1.3,
        noiseStd: 14,
        shadowStrength: 0.18,
        seed: 501,
      }),
    },
    {
      scenario: 'tampered_url',
      label: '주소 변조 QR (피싱 URL + 기존 서명)',
      expectedDecision: 'REJECT',
      img: simulatePhonePhoto(
        renderSdmqrToRawImage(cases.tamperedUrl, { cellPx: 14, quietCells: 4 }),
        {
          perspectiveTilt: 0.04,
          rotationDeg: -7,
          blurSigma: 1.3,
          noiseStd: 14,
          shadowStrength: 0.18,
          seed: 502,
        }
      ),
    },
    {
      scenario: 'corrupted_sig',
      label: '서명 위조 QR (공식 URL + 위조 64B 서명)',
      expectedDecision: 'REJECT',
      img: simulatePhonePhoto(
        renderSdmqrToRawImage(cases.corruptedSig, { cellPx: 14, quietCells: 4 }),
        {
          perspectiveTilt: 0.04,
          rotationDeg: 6,
          blurSigma: 1.3,
          noiseStd: 14,
          shadowStrength: 0.18,
          seed: 503,
        }
      ),
    },
    {
      scenario: 'wrong_key',
      label: '다른 키 서명 QR (공식 URL + 공격자 키)',
      expectedDecision: 'REJECT',
      img: simulatePhonePhoto(renderSdmqrToRawImage(cases.wrongKey, { cellPx: 14, quietCells: 4 }), {
        perspectiveTilt: 0.04,
        rotationDeg: -10,
        blurSigma: 1.3,
        noiseStd: 14,
        shadowStrength: 0.18,
        seed: 504,
      }),
    },
    {
      scenario: 'plain_qr',
      label: '일반 사각형 QR (대조군 · 보조 채널 없음)',
      expectedDecision: 'REJECT',
      img: simulatePhonePhoto(
        renderSdmqrToRawImage(cases.normal, { cellPx: 14, quietCells: 4, plainSquareMode: true }),
        {
          perspectiveTilt: 0.03,
          rotationDeg: 5,
          blurSigma: 1.1,
          noiseStd: 12,
          shadowStrength: 0.15,
          seed: 505,
        }
      ),
    },
  ];

  const out: FourCaseVerificationRow[] = [];
  for (const item of testItems) {
    await yieldToMainThread();
    const res = await verifySdmqrImage(item.img, params.officialPublicKeyHex);
    const passedTest =
      item.expectedDecision === 'PASS'
        ? res.status === 'AUTHENTIC'
        : res.status !== 'AUTHENTIC' && res.status !== 'QR_NOT_FOUND';

    out.push({
      scenario: item.scenario,
      label: item.label,
      expectedDecision: item.expectedDecision,
      actualStatus: res.status,
      decodedUrl: res.decodedUrl ?? '-',
      passedTest,
      decoderReports: res.hammingErrorsCorrected,
      doubleErrorsDetected: res.doubleErrorsDetected,
      meanConfidencePct: Math.round(res.meanOrientationConfidence * 1000) / 10,
      summary: res.summary,
    });
  }

  return out;
}
