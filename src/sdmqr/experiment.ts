/**
 * SDMQR Optical Stress Simulator & Automated Experiment Benchmarks (Activities #4 & #5)
 *
 * Simulates real smartphone photography degradations on a rendered SDMQR image:
 *  - Perspective projective tilt + rotation + slight scale
 *  - Separable Gaussian optical defocus blur
 *  - Uneven diagonal lighting / shadow gradient
 *  - Sensor ISO Gaussian noise + print ink dot-gain / slight smudge
 */

import { generateFourAttackCases, generateSdmqr } from './encoder';
import { HAMMING_MODE_LIST } from './hamming';
import { renderSdmqrToRawImage } from './renderer';
import { computeHomography, verifySdmqrImage } from './vision';
import type {
  AttackScenario,
  HammingMode,
  Point2D,
  RawImage,
  VerifyStatus,
} from './types';

export interface OpticalStressParams {
  /** Perspective corner jitter (fraction of image width, e.g. 0.04..0.10) */
  perspectiveTilt: number;
  /** In-plane rotation in degrees (e.g. -18..+18) */
  rotationDeg: number;
  /** Separable Gaussian blur sigma in pixels (e.g. 0..2.4) */
  blurSigma: number;
  /** Additive sensor noise standard deviation (0..35 gray levels) */
  noiseStd: number;
  /** Diagonal uneven illumination contrast (0..0.45) */
  shadowStrength: number;
  /** Localized smudge / micro-glint spot count inside data region (0 = none) */
  smudgeSpots?: number;
  /** Localized smudge spot radius in px (0 = none) */
  smudgeRadiusPx?: number;
  /** PRNG seed for deterministic reproducible experiments */
  seed: number;
}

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

/** Applies realistic smartphone camera optical distortions to a clean rendered SDMQR RawImage */
export function simulatePhonePhoto(src: RawImage, params: OpticalStressParams): RawImage {
  const rng = makeRng(params.seed);
  const sw = src.width;
  const sh = src.height;

  // Pad output canvas slightly so tilted/rotated QR stays inside frame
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

  // Inverse homography: destination camera pixel -> source clean QR pixel
  const H_dstToSrc = computeHomography(dstQuad, srcQuad);
  const work = new Float32Array(outW * outH);
  work.fill(238); // bright matte paper backdrop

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

  // Optional localized physical smudges / print scratches / specular glare streaks inside QR data body
  // (stays inside the central data region so jsQR still locks while testing Hamming + interleaving!)
  const spotCount = params.smudgeSpots ?? (params.smudgeRadiusPx && params.smudgeRadiusPx > 0 ? 1 : 0);
  if (spotCount > 0 && params.smudgeRadiusPx && params.smudgeRadiusPx > 0) {
    const rad = params.smudgeRadiusPx;
    const rad2 = rad * rad;
    for (let s = 0; s < spotCount; s++) {
      const smX = cx + (rng() - 0.5) * sw * 0.46;
      const smY = cy + (rng() - 0.5) * sh * 0.46;
      // Draw a short directional glare/ink smear streak (45 deg) that realistically biases local ellipse moments!
      const angle = (s % 2 === 0 ? 1 : -1) * (Math.PI / 4);
      const len = rad * 1.4;
      const cosA = Math.cos(angle);
      const sinA = Math.sin(angle);
      const targetTone = s % 3 === 0 ? 245 : 22; // specular white glare or dark ink bleed
      const steps = Math.max(3, Math.ceil(len / 2));
      for (let st = -steps; st <= steps; st++) {
        const pxC = smX + (st / steps) * len * cosA;
        const pyC = smY + (st / steps) * len * sinA;
        const y0 = Math.max(0, Math.floor(pyC - rad * 0.55));
        const y1 = Math.min(outH - 1, Math.ceil(pyC + rad * 0.55));
        const x0 = Math.max(0, Math.floor(pxC - rad * 0.55));
        const x1 = Math.min(outW - 1, Math.ceil(pxC + rad * 0.55));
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

  // Separable Gaussian defocus blur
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

  // Uneven shadow gradient + sensor ISO noise -> RGBA RawImage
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

export interface HammingBenchmarkRow {
  mode: HammingMode;
  label: string;
  shortLabel: string;
  codeRatePct: number;
  qrVersion: number;
  gridSize: number;
  usedBits: number;
  totalDarkModules: number;
  printMm: number;
  trials: number;
  successCount: number;
  successRatePct: number;
  avgErrorsCorrected: number;
  avgDoubleErrorsDetected: number;
  avgDecodeMs: number;
}

function yieldToMainThread(): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, 0));
}

/**
 * Runs Activity #4 comparison across all 6 Hamming modes under realistic optical degradations:
 * compares verification success rate, QR version/size, print size (mm), and ECC corrections!
 * Yields between trials so browser UI remains 100% responsive and streams rows live.
 */
export async function runHammingComparisonBenchmark(params: {
  url: string;
  privateKeyHex: string;
  publicKeyHex: string;
  trialsPerMode?: number;
  stressLevel?: 'mild' | 'moderate' | 'harsh';
  onProgress?: (doneModes: number, totalModes: number, currentLabel: string) => void;
  onRowComplete?: (row: HammingBenchmarkRow, allSoFar: HammingBenchmarkRow[]) => void;
  shouldCancel?: () => boolean;
}): Promise<HammingBenchmarkRow[]> {
  const trials = params.trialsPerMode ?? 6;
  const level = params.stressLevel ?? 'moderate';

  // Optical stress presets calibrated at cellPx = 12 so jsQR reliably locks while
  // realistic blur + sensor noise + micro-smudges induce ellipse orientation bit errors!
  const cfg =
    level === 'mild'
      ? { tilt: 0.025, rot: 7, blur: 0.85, noise: 10, shadow: 0.14, spots: 2, smudge: 6 }
      : level === 'harsh'
      ? { tilt: 0.045, rot: 12, blur: 1.25, noise: 18, shadow: 0.24, spots: 9, smudge: 8 }
      : { tilt: 0.035, rot: 9, blur: 1.05, noise: 14, shadow: 0.18, spots: 5, smudge: 7 };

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
    let totalCorrected = 0;
    let totalDed = 0;
    let totalMs = 0;

    for (let t = 0; t < trials; t++) {
      if (params.shouldCancel?.()) break;
      await yieldToMainThread();
      const degraded = simulatePhonePhoto(cleanImg, {
        perspectiveTilt: cfg.tilt,
        rotationDeg: (t % 2 === 0 ? 1 : -1) * (cfg.rot * (0.4 + 0.6 * ((t + 1) / trials))),
        blurSigma: cfg.blur + (t % 3) * 0.08,
        noiseStd: cfg.noise + (t % 3) * 2,
        shadowStrength: cfg.shadow,
        smudgeSpots: cfg.spots,
        smudgeRadiusPx: cfg.smudge,
        seed: 202600 + mIdx * 100 + t * 17,
      });

      const res = await verifySdmqrImage(degraded, params.publicKeyHex);
      if (res.status === 'AUTHENTIC') successCount++;
      totalCorrected += res.hammingErrorsCorrected;
      totalDed += res.doubleErrorsDetected;
      totalMs += res.decodeMs;
    }

    if (params.shouldCancel?.()) break;

    const row: HammingBenchmarkRow = {
      mode: info.id,
      label: info.label,
      shortLabel: info.shortLabel,
      codeRatePct: Math.round(info.codeRate * 1000) / 10,
      qrVersion: code.qrVersion,
      gridSize: code.gridSize,
      usedBits: code.usedEllipseBits,
      totalDarkModules: code.totalDataDarkModules,
      printMm: code.recommendedPrintMm,
      trials,
      successCount,
      successRatePct: Math.round((successCount / trials) * 1000) / 10,
      avgErrorsCorrected: Math.round((totalCorrected / trials) * 10) / 10,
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
  hammingErrorsCorrected: number;
  doubleErrorsDetected: number;
  meanConfidencePct: number;
  summary: string;
}

/**
 * Runs Activity #5 automated verification on all 4 attack cases + 1 plain square QR control
 * under simulated smartphone camera capture!
 */
export async function runFourCaseAttackVerification(params: {
  authenticUrl: string;
  phishingUrl: string;
  officialPrivateKeyHex: string;
  officialPublicKeyHex: string;
  attackerPrivateKeyHex: string;
  hammingMode: HammingMode;
}): Promise<FourCaseVerificationRow[]> {
  const cases = await generateFourAttackCases({
    authenticUrl: params.authenticUrl,
    phishingUrl: params.phishingUrl,
    officialPrivateKeyHex: params.officialPrivateKeyHex,
    attackerPrivateKeyHex: params.attackerPrivateKeyHex,
    hammingMode: params.hammingMode,
  });

  const testItems: {
    scenario: AttackScenario | 'plain_qr';
    label: string;
    expectedDecision: 'PASS' | 'REJECT';
    img: RawImage;
  }[] = [
    {
      scenario: 'normal',
      label: '① 정상 QR (공식 URL + 공식 키 서명)',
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
      label: '② 주소 변조 QR (피싱 URL + 기존 서명 재사용)',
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
      label: '③ 서명 위조/손상 QR (공식 URL + 잘못된 서명)',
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
      label: '④ 다른 키 서명 QR (공식 URL + 공격자 키 서명)',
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
      label: '⑤ 대조군: 일반 사각형 QR (보조 채널 없음)',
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
      hammingErrorsCorrected: res.hammingErrorsCorrected,
      doubleErrorsDetected: res.doubleErrorsDetected,
      meanConfidencePct: Math.round(res.meanOrientationConfidence * 1000) / 10,
      summary: res.summary,
    });
  }

  return out;
}
