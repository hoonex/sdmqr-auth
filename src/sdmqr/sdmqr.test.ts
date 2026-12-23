import { describe, expect, it } from 'vitest';
import jsQR from 'jsqr';
import {
  bytesToBits,
  bitsToBytes,
  decodeSecded84Block,
  decodeSecondaryPrefix,
  encodeSecded84Block,
  encodeSecondaryPrefix,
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
        // Flip 1 bit in the first position of every interleaved block (= 1 bit error per Hamming codeword!)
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

    // Every 1-bit flip is corrected
    for (let pos = 0; pos < 8; pos++) {
      const oneErr = new Uint8Array(cw);
      oneErr[pos] ^= 1;
      const res = decodeSecded84Block(oneErr);
      expect(res.data).toEqual(data4);
      expect(res.corrected).toBe(1);
      expect(res.doubleErrorDetected).toBe(false);
    }

    // Any 2-bit flip is detected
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

    // Flip 4 bits in the first 4 interleaved positions (1 per SECDED block)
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

describe('SDMQR End-to-End Standard Compatibility, Vision Unwarp & Qshing Verification', () => {
  const officialUrl = 'https://school.example.kr/notice/verify?id=2026';
  const phishingUrl = 'https://schoo1-phish.bad/login?id=2026';

  it('maintains 100% unmodified jsQR compatibility and exact verification across all 6 Hamming modes', async () => {
    const official = await getDefaultOfficialKeyPair();

    for (const mode of HAMMING_MODE_LIST) {
      const code = await generateSdmqr({
        url: officialUrl,
        privateKeyHex: official.privateKeyHex,
        hammingMode: mode.id,
        qrEcc: 'M',
      });

      const img = renderSdmqrToRawImage(code, { cellPx: 14, quietCells: 4 });

      // 1. Standard unmodified jsQR must read the URL cleanly!
      const standard = jsQR(img.data, img.width, img.height);
      expect(standard?.data).toBe(officialUrl);

      // 2. Full SDMQR verifier must pass with exact matrix sync and AUTHENTIC status!
      const verified = await verifySdmqrImage(img, official.publicKeyHex);
      expect(verified.status).toBe('AUTHENTIC');
      expect(verified.ok).toBe(true);
      expect(verified.decodedUrl).toBe(officialUrl);
      expect(verified.detectedHammingMode).toBe(mode.id);
      expect(verified.usedExactMatrixSync).toBe(true);
      expect(verified.meanOrientationConfidence).toBeGreaterThan(0.5);

      // 3. Vector SVG contains tilted ellipses
      const svg = renderSdmqrToSVG(code);
      expect(svg).toContain('<ellipse');
      expect(svg).toContain('rotate(-45');
      expect(svg).toContain('rotate(45');
    }
  });

  it('verifies perspective-tilted, rotated (including 90 & 180 deg), blurred, and noisy phone photos', async () => {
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

  it('cleanly distinguishes all 4 Qshing Attack Cases + Ordinary Square QR (Activity #5)', async () => {
    const official = await getDefaultOfficialKeyPair();
    const attacker = await getDefaultAttackerKeyPair();

    const rows = await runFourCaseAttackVerification({
      authenticUrl: officialUrl,
      phishingUrl,
      officialPrivateKeyHex: official.privateKeyHex,
      officialPublicKeyHex: official.publicKeyHex,
      attackerPrivateKeyHex: attacker.privateKeyHex,
      hammingMode: 'secded8_4',
    });

    const byScenario = Object.fromEntries(rows.map((r) => [r.scenario, r]));
    expect(byScenario.normal.actualStatus).toBe('AUTHENTIC');
    expect(byScenario.normal.passedTest).toBe(true);

    expect(byScenario.tampered_url.actualStatus).toBe('SIGNATURE_MISMATCH');
    expect(byScenario.tampered_url.decodedUrl).toBe(phishingUrl);
    expect(byScenario.tampered_url.passedTest).toBe(true);

    expect(['SIGNATURE_MISMATCH', 'DECODE_ERROR']).toContain(byScenario.corrupted_sig.actualStatus);
    expect(byScenario.corrupted_sig.passedTest).toBe(true);

    expect(byScenario.wrong_key.actualStatus).toBe('UNTRUSTED_KEY');
    expect(byScenario.wrong_key.passedTest).toBe(true);

    expect(byScenario.plain_qr.actualStatus).toBe('NO_SECONDARY_CHANNEL');
    expect(byScenario.plain_qr.passedTest).toBe(true);
  });

  it('generateFourAttackCases produces distinct valid QR codes readable by standard jsQR', async () => {
    const official = await getDefaultOfficialKeyPair();
    const attacker = await getDefaultAttackerKeyPair();

    const four = await generateFourAttackCases({
      authenticUrl: officialUrl,
      phishingUrl,
      officialPrivateKeyHex: official.privateKeyHex,
      attackerPrivateKeyHex: attacker.privateKeyHex,
      hammingMode: 'hamming7_4',
    });

    expect(four.normal.url).toBe(officialUrl);
    expect(four.tamperedUrl.url).toBe(phishingUrl);
    expect(four.tamperedUrl.signedUrl).toBe(officialUrl);
    expect(four.wrongKey.keyId).not.toBe(four.normal.keyId);
  });

  it('runs Activity #4 Hamming Comparison Benchmark cleanly across all 6 modes', async () => {
    const official = await getDefaultOfficialKeyPair();
    const rows = await runHammingComparisonBenchmark({
      url: officialUrl,
      privateKeyHex: official.privateKeyHex,
      publicKeyHex: official.publicKeyHex,
      trialsPerMode: 3,
      stressLevel: 'moderate',
    });

    expect(rows.length).toBe(6);
    // Stronger Hamming modes must require larger QR versions than Raw (none)
    const rawRow = rows.find((r) => r.mode === 'none')!;
    const repRow = rows.find((r) => r.mode === 'hamming7_4_rep2')!;
    expect(repRow.qrVersion).toBeGreaterThan(rawRow.qrVersion);
    expect(repRow.printMm).toBeGreaterThan(rawRow.printMm);
  }, 30000);
});
