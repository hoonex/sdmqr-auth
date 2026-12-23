/**
 * SDMQR Qshing-Defense Encoder
 *
 * Pipeline:
 *  1. Sign `signedUrl` (= `signUrlOverride ?? url`) using Ed25519 -> 64-byte (512-bit) signature.
 *  2. Build 48-bit SECDED(8,4)-protected secondary prefix (magic 0x5D, mode, interleave, keyId).
 *  3. Encode 512-bit signature using the selected Hamming / SECDED error-correction mode + interleaving.
 *  4. Select the smallest ISO/IEC 18004 QR version whose non-function dark data modules fit all bits.
 *  5. Assign ellipse orientations: bit 0 -> '/' (-45 deg in screen coords), bit 1 -> '\' (+45 deg).
 *  6. Leave all ISO function patterns as solid black squares so unmodified standard QR scanners read the URL!
 */

import { bytesToHex, signUrlEd25519 } from './crypto';
import { bytesToBits, hammingEncodeBits } from './hamming';
import {
  encodeSecondaryPrefix,
  generateHostQrMatrix,
  PREFIX_CODED_BITS,
} from './qrLayout';
import type {
  AttackScenario,
  HammingMode,
  QrEccLevel,
  SdmqrCode,
  SdmqrEncodeOptions,
  SdmqrModuleCell,
} from './types';

export const DEFAULT_ELLIPSE_MAJOR = 0.54;
export const DEFAULT_ELLIPSE_MINOR = 0.25;

/** Recommended physical print width in mm at ~0.65 mm per QR module (smartphone close-range sweet spot) */
export function estimateRecommendedPrintMm(gridSize: number): number {
  return Math.round(gridSize * 0.65);
}

/** Deterministic pseudo-random filler bit for spare dark modules beyond the coded signature stream */
function spareOrientationBit(row: number, col: number): 0 | 1 {
  const h = ((row * 73 + col * 137 + row * col * 19) ^ (row << 3)) & 1;
  return h === 1 ? 1 : 0;
}

export async function generateSdmqr(options: SdmqrEncodeOptions): Promise<SdmqrCode> {
  const url = options.url.trim();
  if (!url) {
    throw new Error('QR에 담을 URL 또는 텍스트를 입력해주세요.');
  }

  const signedUrl = (options.signUrlOverride ?? url).trim();
  const hammingMode: HammingMode = options.hammingMode ?? 'hamming15_11';
  const qrEcc: QrEccLevel = options.qrEcc ?? 'M';
  const interleave = options.interleave ?? true;
  const ellipseMajor = options.ellipseMajor ?? DEFAULT_ELLIPSE_MAJOR;
  const ellipseMinor = options.ellipseMinor ?? DEFAULT_ELLIPSE_MINOR;
  const scenario: AttackScenario =
    options.scenario ??
    (options.signUrlOverride && options.signUrlOverride.trim() !== url
      ? 'tampered_url'
      : options.corruptSignatureBits && options.corruptSignatureBits > 0
      ? 'corrupted_sig'
      : 'normal');

  // 1. Ed25519 digital signature over `signedUrl` (64 bytes = 512 bits)
  const { signature, publicKey, keyId } = await signUrlEd25519(signedUrl, options.privateKeyHex);

  // 2. Self-describing 48-bit SECDED(8,4) prefix
  const prefixBits = encodeSecondaryPrefix({
    hammingMode,
    interleave,
    keyId,
  });

  // 3. Hamming-encoded 512-bit Ed25519 signature
  const rawSigBits = bytesToBits(signature);
  const codedPayloadBits = hammingEncodeBits(rawSigBits, hammingMode, interleave);

  // Optional deterministic corruption for Attack Case #3 ("잘못된/위조된 서명을 넣은 QR")
  if (options.corruptSignatureBits && options.corruptSignatureBits > 0) {
    const flips = Math.min(options.corruptSignatureBits, codedPayloadBits.length);
    const step = Math.max(1, Math.floor(codedPayloadBits.length / flips));
    for (let i = 0; i < flips; i++) {
      const idx = (i * step + 3) % codedPayloadBits.length;
      codedPayloadBits[idx] ^= 1;
    }
  }

  // 4. Concatenate prefix + coded signature
  const embeddedBits = new Uint8Array(prefixBits.length + codedPayloadBits.length);
  embeddedBits.set(prefixBits, 0);
  embeddedBits.set(codedPayloadBits, prefixBits.length);

  // 5. Generate smallest host QR matrix whose dark data modules fit `embeddedBits`
  const host = generateHostQrMatrix(url, qrEcc, embeddedBits.length);
  const { version, size, maskPattern, darkMap, functionMask, darkDataCoords } = host;

  // Map dark data coordinates to stream indices
  const streamIndexAt = new Int32Array(size * size);
  streamIndexAt.fill(-1);
  for (let i = 0; i < darkDataCoords.length; i++) {
    const { row, col } = darkDataCoords[i];
    if (i < embeddedBits.length) {
      streamIndexAt[row * size + col] = i;
    }
  }

  // 6. Populate complete module descriptor grid
  const cells: SdmqrModuleCell[] = new Array(size * size);
  for (let r = 0; r < size; r++) {
    for (let c = 0; c < size; c++) {
      const idx = r * size + c;
      const isDark = darkMap[idx] === 1;
      const isFunction = functionMask[idx] === 1;
      const sIdx = streamIndexAt[idx];

      let orientationBit: -1 | 0 | 1 = -1;
      if (isDark && !isFunction) {
        if (sIdx >= 0) {
          orientationBit = embeddedBits[sIdx] === 1 ? 1 : 0;
        } else {
          orientationBit = spareOrientationBit(r, c);
        }
      }

      cells[idx] = {
        row: r,
        col: c,
        isDark,
        isFunction,
        orientationBit,
        streamIndex: sIdx,
      };
    }
  }

  const totalDataDarkModules = darkDataCoords.length;
  const usedEllipseBits = embeddedBits.length;

  return {
    url,
    signedUrl,
    scenario,
    qrVersion: version,
    gridSize: size,
    qrEcc,
    maskPattern,
    hammingMode,
    interleave,
    keyId,
    signerPublicKeyHex: bytesToHex(publicKey),
    signatureHex: bytesToHex(signature),
    totalDataDarkModules,
    usedEllipseBits,
    prefixBits: PREFIX_CODED_BITS,
    payloadCodedBits: codedPayloadBits.length,
    utilizationPct: (usedEllipseBits / Math.max(1, totalDataDarkModules)) * 100,
    recommendedPrintMm: estimateRecommendedPrintMm(size),
    ellipseMajor,
    ellipseMinor,
    cells,
    embeddedBits,
  };
}

export interface FourAttackCasesResult {
  normal: SdmqrCode;
  tamperedUrl: SdmqrCode;
  corruptedSig: SdmqrCode;
  wrongKey: SdmqrCode;
}

/**
 * Generates all 4 Qshing verification test QR codes required for Activity #5:
 *  1. 정상 QR (Official URL + Official Key Signature)
 *  2. 주소 변조 QR (Phishing URL + Reused Official Signature from Official URL)
 *  3. 서명 위조/손상 QR (Official URL + Corrupted Signature bits)
 *  4. 다른 키 서명 QR (Official URL + Valid Signature made by Attacker's Private Key)
 */
export async function generateFourAttackCases(params: {
  authenticUrl: string;
  phishingUrl: string;
  officialPrivateKeyHex: string;
  attackerPrivateKeyHex: string;
  hammingMode: HammingMode;
  qrEcc?: QrEccLevel;
  interleave?: boolean;
}): Promise<FourAttackCasesResult> {
  const {
    authenticUrl,
    phishingUrl,
    officialPrivateKeyHex,
    attackerPrivateKeyHex,
    hammingMode,
    qrEcc = 'M',
    interleave = true,
  } = params;

  const [normal, tamperedUrl, corruptedSig, wrongKey] = await Promise.all([
    generateSdmqr({
      url: authenticUrl,
      privateKeyHex: officialPrivateKeyHex,
      hammingMode,
      qrEcc,
      interleave,
      scenario: 'normal',
    }),
    generateSdmqr({
      url: phishingUrl,
      signUrlOverride: authenticUrl,
      privateKeyHex: officialPrivateKeyHex,
      hammingMode,
      qrEcc,
      interleave,
      scenario: 'tampered_url',
    }),
    generateSdmqr({
      url: authenticUrl,
      privateKeyHex: officialPrivateKeyHex,
      hammingMode,
      qrEcc,
      interleave,
      corruptSignatureBits: 120,
      scenario: 'corrupted_sig',
    }),
    generateSdmqr({
      url: authenticUrl,
      privateKeyHex: attackerPrivateKeyHex,
      hammingMode,
      qrEcc,
      interleave,
      scenario: 'wrong_key',
    }),
  ]);

  return { normal, tamperedUrl, corruptedSig, wrongKey };
}
