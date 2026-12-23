import { describe, expect, it } from 'vitest';
import jsQR from 'jsqr';
import {
  bytesToBits,
  bitsToBytes,
  compareVerifyResultWithGroundTruth,
  decodeSecded84Block,
  decodeSecondaryPrefix,
  encodeSecded84Block,
  encodeSecondaryPrefix,
  evaluateAllHammingModesOnMeasuredErrors,
  generateFourAttackCases,
  generateSdmqr,
  getDefaultAttackerKeyPair,
  getDefaultOfficialKeyPair,
  HAMMING_MODE_LIST,
  hammingDecodeBits,
  hammingEncodeBits,
  renderSdmqrToRawImage,
  renderSdmqrToSVG,
  runFourCaseAttackVerification,
  runHammingComparisonBenchmark,
  simulatePhonePhoto,
  verifySdmqrImage,
} from './index';

describe('SDMQR Hamming & SECDED Error Correction', () => {
  it('round-trips 512-bit payloads and corrects 1-bit error per codeword across all Hamming modes', () => {
    const rawBytes = new Uint8Array(64);
    for (let i = 0; i < 64; i++) rawBytes[i] = (i * 37 + 11) & 0xff;
    const rawBits = bytesToBits(rawBytes);

    for (const mode of HAMMING_MODE_LIST) {
      const coded = hammingEncodeBits(rawBits, mode.id, true);
      const clean = hammingDecodeBits(coded, rawBits.length, mode.id, true);
      expect(bitsToBytes(clean.bits, 64)).toEqual(rawBytes);

      if (mode.id !== 'none') {
        const blockCount = Math.ceil(rawBits.length / mode.k);
        const noisy = new Uint8Array(coded);
        for (let b = 0; b < blockCount; b++) {
          noisy[b] ^= 1;
        }
        const soft = new Float32Array(noisy.length);
        for (let i = 0; i < noisy.length; i++) {
          soft[i] = noisy[i] === 1 ? 0.5 : -0.5;
        }
        const fixed = hammingDecodeBits(noisy, rawBits.length, mode.id, true, soft);
        expect(bitsToBytes(fixed.bits, 64)).toEqual(rawBytes);
        expect(fixed.errorsCorrected).toBeGreaterThanOrEqual(blockCount);
      }
    }
  });

  it('SECDED(8,4) corrects single-bit errors and detects double-bit errors', () => {
    const data4 = new Uint8Array([1, 0, 1, 1]);
    const cw = encodeSecded84Block(data4);

    for (let pos = 0; pos < 8; pos++) {
      const oneErr = new Uint8Array(cw);
      oneErr[pos] ^= 1;
      const res = decodeSecded84Block(oneErr);
      expect(res.data).toEqual(data4);
      expect(res.corrected).toBe(1);
      expect(res.doubleErrorDetected).toBe(false);
    }

    const twoErr = new Uint8Array(cw);
    twoErr[1] ^= 1;
    twoErr[5] ^= 1;
    const res2 = decodeSecded84Block(twoErr);
    expect(res2.doubleErrorDetected).toBe(true);
  });

  it('48-bit SECDED secondary prefix survives scattered single-bit errors', () => {
    const prefix = encodeSecondaryPrefix({
      hammingMode: 'secded8_4',
      interleave: true,
      keyId: 0xab,
    });
    expect(prefix.length).toBe(48);

    const noisy = new Uint8Array(prefix);
    noisy[0] ^= 1;
    noisy[1] ^= 1;
    noisy[2] ^= 1;
    noisy[3] ^= 1;

    const dec = decodeSecondaryPrefix(noisy);
    expect(dec.ok).toBe(true);
    if (dec.ok) {
      expect(dec.prefix.hammingMode).toBe('secded8_4');
      expect(dec.prefix.interleave).toBe(true);
      expect(dec.prefix.keyId).toBe(0xab);
      expect(dec.errorsCorrected).toBe(4);
    }
  });
});

describe('SDMQR Exhaustive 48-Case Attack Matrix, Ground-Truth BER & Replay', () => {
  const officialUrl = 'https://school.example.kr/notice/verify?id=2026';
  const phishingUrl = 'https://schoo1-phish.bad/login?id=2026';

  it('verifies ALL 48 combinations (6 Hamming modes x 2 interleave x 4 attack scenarios) — forged sig NEVER passes!', async () => {
    const official = await getDefaultOfficialKeyPair();
    const attacker = await getDefaultAttackerKeyPair();

    for (const mode of HAMMING_MODE_LIST) {
      for (const interleave of [true, false]) {
        const four = await generateFourAttackCases({
          authenticUrl: officialUrl,
          phishingUrl,
          officialPrivateKeyHex: official.privateKeyHex,
          attackerPrivateKeyHex: attacker.privateKeyHex,
          hammingMode: mode.id,
          interleave,
        });

        // 1. Normal -> AUTHENTIC + jsQR reads URL
        const normalImg = renderSdmqrToRawImage(four.normal, { cellPx: 12, quietCells: 4 });
        expect(jsQR(normalImg.data, normalImg.width, normalImg.height)?.data).toBe(officialUrl);
        const normalRes = await verifySdmqrImage(normalImg, official.publicKeyHex);
        expect(normalRes.status).toBe('AUTHENTIC');
        expect(normalRes.ok).toBe(true);

        // 2. Tampered URL -> SIGNATURE_MISMATCH (NEVER AUTHENTIC)
        const tamperedImg = renderSdmqrToRawImage(four.tamperedUrl, { cellPx: 12, quietCells: 4 });
        const tamperedRes = await verifySdmqrImage(tamperedImg, official.publicKeyHex);
        expect(tamperedRes.status).toBe('SIGNATURE_MISMATCH');
        expect(tamperedRes.ok).toBe(false);
        expect(tamperedRes.decodedUrl).toBe(phishingUrl);

        // 3. Forged Signature -> SIGNATURE_MISMATCH across ALL 12 Hamming/interleave combinations!
        const forgedImg = renderSdmqrToRawImage(four.corruptedSig, { cellPx: 12, quietCells: 4 });
        const forgedRes = await verifySdmqrImage(forgedImg, official.publicKeyHex);
        expect(forgedRes.status).toBe('SIGNATURE_MISMATCH');
        expect(forgedRes.ok).toBe(false);

        // 4. Wrong Key -> UNTRUSTED_KEY
        const wrongKeyImg = renderSdmqrToRawImage(four.wrongKey, { cellPx: 12, quietCells: 4 });
        const wrongKeyRes = await verifySdmqrImage(wrongKeyImg, official.publicKeyHex);
        expect(wrongKeyRes.status).toBe('UNTRUSTED_KEY');
        expect(wrongKeyRes.ok).toBe(false);
      }
    }
  }, 45000);

  it('produces valid vector SVG with tilted ellipses', async () => {
    const official = await getDefaultOfficialKeyPair();
    const code = await generateSdmqr({
      url: officialUrl,
      privateKeyHex: official.privateKeyHex,
      hammingMode: 'hamming15_11',
    });
    const svg = renderSdmqrToSVG(code);
    expect(svg).toContain('<ellipse');
    expect(svg).toContain('rotate(-45');
    expect(svg).toContain('rotate(45');
  });

  it('verifies perspective-tilted, rotated (90 & 180 deg), blurred, and noisy phone photos', async () => {
    const official = await getDefaultOfficialKeyPair();
    const code = await generateSdmqr({
      url: officialUrl,
      privateKeyHex: official.privateKeyHex,
      hammingMode: 'hamming15_11',
      qrEcc: 'M',
    });
    const cleanImg = renderSdmqrToRawImage(code, { cellPx: 16, quietCells: 4 });

    for (const rot of [12, -16, 90, 180]) {
      const photo = simulatePhonePhoto(cleanImg, {
        perspectiveTilt: 0.05,
        rotationDeg: rot,
        blurSigma: 1.5,
        noiseStd: 18,
        shadowStrength: 0.24,
        seed: 700 + Math.abs(rot),
      });

      const res = await verifySdmqrImage(photo, official.publicKeyHex);
      expect(res.status).toBe('AUTHENTIC');
      expect(res.ok).toBe(true);
      expect(res.decodedUrl).toBe(officialUrl);
    }
  });

  it('measures exact Ground-Truth raw bit errors and runs single-photo 6-mode Hamming replay', async () => {
    const official = await getDefaultOfficialKeyPair();
    const code = await generateSdmqr({
      url: officialUrl,
      privateKeyHex: official.privateKeyHex,
      hammingMode: 'secded8_4',
      interleave: true,
    });
    const cleanImg = renderSdmqrToRawImage(code, { cellPx: 14, quietCells: 4 });
    const degraded = simulatePhonePhoto(cleanImg, {
      perspectiveTilt: 0.035,
      rotationDeg: 8,
      blurSigma: 1.1,
      noiseStd: 14,
      shadowStrength: 0.18,
      smudgeSpots: 6,
      smudgeRadiusPx: 8,
      seed: 901,
    });

    const res = await verifySdmqrImage(degraded, official.publicKeyHex);
    expect(res.rawBits).toBeDefined();

    const gt = await compareVerifyResultWithGroundTruth(res, official.privateKeyHex, {
      url: officialUrl,
      hammingMode: 'secded8_4',
      interleave: true,
    });
    expect(gt).not.toBeNull();
    if (gt) {
      expect(gt.comparedBits).toBe(code.embeddedBits.length);
      expect(gt.totalRawBitErrors).toBe(gt.prefixBitErrors + gt.payloadBitErrors);
      expect(gt.blocksWith0Err + gt.blocksWith1Err + gt.blocksWith2PlusErr).toBe(128);

      const replay = await evaluateAllHammingModesOnMeasuredErrors({
        url: officialUrl,
        privateKeyHex: official.privateKeyHex,
        publicKeyHex: official.publicKeyHex,
        measuredErrorMask: gt.measuredErrorMask,
        alignedMargins: gt.alignedMargins,
        interleave: true,
        alignments: 20,
      });
      expect(replay.length).toBe(6);
      expect(replay.every((r) => r.alignmentsTested === 20)).toBe(true);
    }
  });

  it('cleanly distinguishes all 4 Attack Cases + Ordinary Square QR under optical simulation', async () => {
    const official = await getDefaultOfficialKeyPair();
    const attacker = await getDefaultAttackerKeyPair();

    const rows = await runFourCaseAttackVerification({
      authenticUrl: officialUrl,
      phishingUrl,
      officialPrivateKeyHex: official.privateKeyHex,
      officialPublicKeyHex: official.publicKeyHex,
      attackerPrivateKeyHex: attacker.privateKeyHex,
      hammingMode: 'hamming7_4',
      interleave: false,
    });

    const byScenario = Object.fromEntries(rows.map((r) => [r.scenario, r]));
    expect(byScenario.normal.actualStatus).toBe('AUTHENTIC');
    expect(byScenario.tampered_url.actualStatus).toBe('SIGNATURE_MISMATCH');
    expect(byScenario.corrupted_sig.actualStatus).toBe('SIGNATURE_MISMATCH');
    expect(byScenario.wrong_key.actualStatus).toBe('UNTRUSTED_KEY');
    expect(byScenario.plain_qr.actualStatus).toBe('NO_SECONDARY_CHANNEL');
    expect(rows.every((r) => r.passedTest)).toBe(true);
  });

  it('runs Hamming Comparison Simulation cleanly and measures true raw bit errors separately', async () => {
    const official = await getDefaultOfficialKeyPair();
    const rows = await runHammingComparisonBenchmark({
      url: officialUrl,
      privateKeyHex: official.privateKeyHex,
      publicKeyHex: official.publicKeyHex,
      trialsPerMode: 3,
      stressLevel: 'moderate',
    });

    expect(rows.length).toBe(6);
    const rawRow = rows.find((r) => r.mode === 'none')!;
    const repRow = rows.find((r) => r.mode === 'hamming7_4_rep2')!;
    expect(repRow.qrVersion).toBeGreaterThan(rawRow.qrVersion);
    expect(repRow.gridSize).toBeGreaterThan(rawRow.gridSize);
  }, 30000);
});
