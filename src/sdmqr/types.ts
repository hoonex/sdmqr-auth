export type HammingMode =
  | 'none'
  | 'hamming31_26'
  | 'hamming15_11'
  | 'hamming7_4'
  | 'secded8_4'
  | 'hamming7_4_rep2';

export type QrEccLevel = 'L' | 'M' | 'Q' | 'H';

export type AttackScenario =
  | 'normal'
  | 'tampered_url'
  | 'corrupted_sig'
  | 'wrong_key';

export type VerifyStatus =
  | 'AUTHENTIC'
  | 'SIGNATURE_MISMATCH'
  | 'UNTRUSTED_KEY'
  | 'DECODE_ERROR'
  | 'NO_SECONDARY_CHANNEL'
  | 'QR_NOT_FOUND';

export interface KeyPairInfo {
  label: string;
  keyId: number; // 1-byte fingerprint (pubKey[0])
  privateKeyHex: string;
  publicKeyHex: string;
}

export interface RawImage {
  data: Uint8ClampedArray;
  width: number;
  height: number;
}

export interface Point2D {
  x: number;
  y: number;
}

export interface HammingModeInfo {
  id: HammingMode;
  codeId: number; // 0..5 stored in 3-bit prefix
  label: string;
  shortLabel: string;
  n: number;
  k: number;
  codeRate: number;
  correctBitsPerBlock: number;
  detectDoubleBit: boolean;
  description: string;
}

export interface SdmqrEncodeOptions {
  url: string;
  privateKeyHex: string;
  /** Optional alternate URL to sign instead of `url` (Attack Case #2: URL tampered, reused original signature) */
  signUrlOverride?: string;
  hammingMode?: HammingMode;
  qrEcc?: QrEccLevel;
  interleave?: boolean;
  /**
   * Attack Case #3: replace the 64-byte Ed25519 signature with an invalid forged 64-byte payload
   * BEFORE Hamming encoding so Hamming does not "repair" it back into a valid signature.
   */
  forgeInvalidSignature?: boolean;
  /** Override scenario tag for display/experiment logging */
  scenario?: AttackScenario;
  /** Semi-major axis as fraction of cell size (default 0.54) */
  ellipseMajor?: number;
  /** Semi-minor axis as fraction of cell size (default 0.25) */
  ellipseMinor?: number;
}

export interface SdmqrModuleCell {
  row: number;
  col: number;
  isDark: boolean;
  isFunction: boolean;
  /** Bit encoded in ellipse orientation: 0 = '/' (-45 deg), 1 = '\' (+45 deg), -1 = none/function */
  orientationBit: -1 | 0 | 1;
  /** Index in the coded secondary channel bit stream (-1 if spare/padding or function) */
  streamIndex: number;
}

export interface SdmqrCode {
  url: string;
  signedUrl: string;
  scenario: AttackScenario;
  qrVersion: number;
  gridSize: number;
  qrEcc: QrEccLevel;
  maskPattern: number;
  hammingMode: HammingMode;
  interleave: boolean;
  keyId: number;
  signerPublicKeyHex: string;
  signatureHex: string;
  totalDataDarkModules: number;
  usedEllipseBits: number;
  prefixBits: number;
  payloadCodedBits: number;
  utilizationPct: number;
  ellipseMajor: number;
  ellipseMinor: number;
  /** Flat array of gridSize * gridSize */
  cells: SdmqrModuleCell[];
  /** Exact coded secondary bit stream embedded into the dark data ellipses */
  embeddedBits: Uint8Array;
}

export interface OrientationSample {
  row: number;
  col: number;
  streamIndex: number;
  bit: 0 | 1;
  /** Normalized central-moment orientation score r = 2*mu11/(mu20+mu02) in [-1, +1]; <0 = '/', >0 = '\' */
  score: number;
  confidence: number;
}

/** True raw bit error comparison against a known ground-truth SDMQR bit stream */
export interface GroundTruthComparison {
  comparedBits: number;
  prefixBitErrors: number;
  payloadBitErrors: number;
  totalRawBitErrors: number;
  rawBerPct: number;
  blocksWith0Err: number;
  blocksWith1Err: number;
  blocksWith2PlusErr: number;
  /** 1 where demodulated raw bit disagreed with ground-truth bit, 0 where it matched */
  measuredErrorMask: Uint8Array;
  /** Signed soft margin oriented to ground truth (>0 correct polarity, <0 flipped polarity) */
  alignedMargins: Float32Array;
}

export interface VerifyResult {
  ok: boolean;
  status: VerifyStatus;
  summary: string;
  detail: string;
  decodedUrl?: string;
  qrVersion?: number;
  gridSize?: number;
  detectedHammingMode?: HammingMode;
  detectedInterleave?: boolean;
  detectedKeyId?: number;
  expectedKeyId?: number;
  recoveredSignatureHex?: string;
  signatureValid: boolean;
  keyIdMatched: boolean;
  prefixErrorsCorrected: number;
  hammingBlocksTotal: number;
  /** Decoder-reported syndrome / copy-disagreement actions (NOT guaranteed to equal true raw bit errors!) */
  hammingErrorsCorrected: number;
  doubleErrorsDetected: number;
  meanOrientationConfidence: number;
  usedExactMatrixSync: boolean;
  decodeMs: number;
  corners?: [Point2D, Point2D, Point2D, Point2D];
  unwarpedImage?: RawImage;
  orientationSamples?: OrientationSample[];
  /** Raw demodulated orientation bits across all dark data modules */
  rawBits?: Uint8Array;
  /** Raw signed orientation scores r in [-1, +1] across all dark data modules */
  softScores?: Float32Array;
}

export interface SinglePhotoHammingReplayRow {
  mode: HammingMode;
  label: string;
  shortLabel: string;
  codeRatePct: number;
  requiredBits: number;
  qrVersion: number;
  gridSize: number;
  alignmentsTested: number;
  successCount: number;
  successRatePct: number;
  avgTrueBitErrors: number;
  avgDecoderReports: number;
  avgDoubleErrorsDetected: number;
  directCoverage: boolean;
}

export interface ExperimentLogEntry {
  id: string;
  timestamp: string;
  source: 'camera' | 'photo' | 'simulation';
  scenario: AttackScenario | 'unknown';
  hammingMode: HammingMode;
  qrVersion: number;
  gridSize: number;
  /** User-measured actual printed QR width in mm (empty string if not measured) */
  actualPrintMm: string;
  /** User-measured capture distance in cm (empty string if not measured) */
  captureDistanceCm: string;
  /** Whether the user verified that a native phone QR camera read the URL */
  nativeQrCameraResult: 'untested' | 'ok' | 'fail';
  status: VerifyStatus;
  /** Decoder-reported correction actions (may include miscorrections) */
  decoderReportedCorrections: number;
  doubleErrorsDetected: number;
  /** True raw bit errors compared against known ground truth (null if ground truth unavailable) */
  trueRawBitErrors: number | null;
  trueRawBitTotal: number | null;
  trueRawBerPct: number | null;
  meanConfidence: number;
  decodeMs: number;
  note: string;
}
