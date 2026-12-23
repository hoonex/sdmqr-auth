/**
 * SDMQR High-Precision Renderer (Raw RGBA Supersampled, HTML5 Canvas, Vector SVG, 4-Case A4 Print Sheet).
 *
 * Geometry convention (matching 42765.jpg & image coordinates where +x is right, +y is down):
 *  - ISO function patterns (finders, alignment, timing, format, version): solid crisp black squares.
 *  - Dark data modules: tilted ellipses with semi-axes (a = 0.54*cell, b = 0.25*cell):
 *      bit 0 -> '/' (tilted bottom-left to top-right, screen rotate -45 deg, mu11 < 0)
 *      bit 1 -> '\' (tilted top-left to bottom-right, screen rotate +45 deg, mu11 > 0)
 */

import { HAMMING_MODES } from './hamming';
import type { FourAttackCasesResult } from './encoder';
import type { RawImage, SdmqrCode } from './types';

const SQRT1_2 = Math.SQRT1_2;

export interface RenderOptions {
  /** Pixels per QR module for raw rasterizer (default 18) */
  cellPx?: number;
  /** Target output width/height in px for Canvas rendering (default 760) */
  targetPx?: number;
  /** Quiet zone thickness in QR modules (default 4, per ISO/IEC 18004) */
  quietCells?: number;
  /** Visual debug overlay: color bit 0 ('/') blue and bit 1 ('\') orange for report/demo */
  showOrientationOverlay?: boolean;
  /** Render ordinary solid-square QR instead of tilted ellipses (for baseline comparison / negative test) */
  plainSquareMode?: boolean;
}

/**
 * Pure analytical 4x4 supersampled RGBA rasterizer (zero DOM dependencies — runs in Node & Browser).
 * Produces publication-sharp anti-aliased tilted ellipses for both testing and export.
 */
export function renderSdmqrToRawImage(code: SdmqrCode, options: RenderOptions = {}): RawImage {
  const cellPx = Math.max(8, Math.round(options.cellPx ?? 18));
  const quietCells = options.quietCells ?? 4;
  const overlay = options.showOrientationOverlay ?? false;
  const plain = options.plainSquareMode ?? false;

  const totalCells = code.gridSize + quietCells * 2;
  const width = totalCells * cellPx;
  const height = width;
  const data = new Uint8ClampedArray(width * height * 4);

  // Fill pure white background
  data.fill(255);

  const a = code.ellipseMajor;
  const b = code.ellipseMinor;
  const invA2 = 1 / (a * a);
  const invB2 = 1 / (b * b);

  // 4x4 subpixel offsets inside a pixel
  const subOffsets = [0.125, 0.375, 0.625, 0.875];
  const invSamples = 1 / 16;

  for (let r = 0; r < code.gridSize; r++) {
    const py0 = (r + quietCells) * cellPx;
    for (let c = 0; c < code.gridSize; c++) {
      const cell = code.cells[r * code.gridSize + c];
      if (!cell.isDark) continue;

      const px0 = (c + quietCells) * cellPx;

      // Solid black square for ISO function patterns OR plain baseline mode
      if (cell.isFunction || plain || cell.orientationBit === -1) {
        for (let dy = 0; dy < cellPx; dy++) {
          let rowOff = ((py0 + dy) * width + px0) * 4;
          for (let dx = 0; dx < cellPx; dx++) {
            data[rowOff] = 12;
            data[rowOff + 1] = 16;
            data[rowOff + 2] = 24;
            data[rowOff + 3] = 255;
            rowOff += 4;
          }
        }
        continue;
      }

      // Color choice for tilted ellipse
      let fgR = 12;
      let fgG = 16;
      let fgB = 24;
      if (overlay) {
        if (cell.streamIndex < 0) {
          fgR = 71;
          fgG = 85;
          fgB = 105; // spare filler slate
        } else if (cell.orientationBit === 0) {
          fgR = 29;
          fgG = 78;
          fgB = 216; // bit 0 '/' -> vivid blue
        } else {
          fgR = 234;
          fgG = 88;
          fgB = 12; // bit 1 '\' -> vivid orange
        }
      }

      const isSlash = cell.orientationBit === 0; // '/' => major along (u - v)

      for (let dy = 0; dy < cellPx; dy++) {
        let rowOff = ((py0 + dy) * width + px0) * 4;
        const vCenter = (dy + 0.5) / cellPx - 0.5;
        for (let dx = 0; dx < cellPx; dx++) {
          // Fast interior/exterior rejection before 4x4 supersampling (~5x speedup, bit-identical edges!)
          const uCenter = (dx + 0.5) / cellPx - 0.5;
          const pC = isSlash ? (uCenter - vCenter) * SQRT1_2 : (uCenter + vCenter) * SQRT1_2;
          const qC = isSlash ? (uCenter + vCenter) * SQRT1_2 : (uCenter - vCenter) * SQRT1_2;
          const dC = pC * pC * invA2 + qC * qC * invB2;

          if (dC > 1.75) {
            rowOff += 4;
            continue;
          }
          if (dC < 0.45) {
            data[rowOff] = fgR;
            data[rowOff + 1] = fgG;
            data[rowOff + 2] = fgB;
            data[rowOff + 3] = 255;
            rowOff += 4;
            continue;
          }

          let inside = 0;
          for (let sy = 0; sy < 4; sy++) {
            const v = (dy + subOffsets[sy]) / cellPx - 0.5;
            for (let sx = 0; sx < 4; sx++) {
              const u = (dx + subOffsets[sx]) / cellPx - 0.5;
              const p = isSlash ? (u - v) * SQRT1_2 : (u + v) * SQRT1_2;
              const q = isSlash ? (u + v) * SQRT1_2 : (u - v) * SQRT1_2;
              if (p * p * invA2 + q * q * invB2 <= 1.0) {
                inside++;
              }
            }
          }

          if (inside > 0) {
            const alpha = inside * invSamples;
            const invAlpha = 1 - alpha;
            data[rowOff] = Math.round(255 * invAlpha + fgR * alpha);
            data[rowOff + 1] = Math.round(255 * invAlpha + fgG * alpha);
            data[rowOff + 2] = Math.round(255 * invAlpha + fgB * alpha);
            data[rowOff + 3] = 255;
          }
          rowOff += 4;
        }
      }
    }
  }

  return { data, width, height };
}

/** Crisp HTML5 Canvas renderer using vector ctx.ellipse() */
export function renderSdmqrToCanvas(
  code: SdmqrCode,
  canvas: HTMLCanvasElement,
  options: RenderOptions = {}
): void {
  const quietCells = options.quietCells ?? 4;
  const targetPx = options.targetPx ?? 760;
  const overlay = options.showOrientationOverlay ?? false;
  const plain = options.plainSquareMode ?? false;

  const totalCells = code.gridSize + quietCells * 2;
  const cellPx = Math.max(4, Math.floor(targetPx / totalCells));
  const outSize = totalCells * cellPx;

  canvas.width = outSize;
  canvas.height = outSize;
  const ctx = canvas.getContext('2d');
  if (!ctx) return;

  ctx.fillStyle = '#ffffff';
  ctx.fillRect(0, 0, outSize, outSize);

  const rx = code.ellipseMajor * cellPx;
  const ry = code.ellipseMinor * cellPx;

  for (let r = 0; r < code.gridSize; r++) {
    const y = (r + quietCells) * cellPx;
    for (let c = 0; c < code.gridSize; c++) {
      const cell = code.cells[r * code.gridSize + c];
      if (!cell.isDark) continue;
      const x = (c + quietCells) * cellPx;

      if (cell.isFunction || plain || cell.orientationBit === -1) {
        ctx.fillStyle = '#0c1018';
        ctx.fillRect(x, y, cellPx + 0.25, cellPx + 0.25);
        continue;
      }

      if (overlay) {
        if (cell.streamIndex < 0) {
          ctx.fillStyle = '#475569';
        } else {
          ctx.fillStyle = cell.orientationBit === 0 ? '#1d4ed8' : '#ea580c';
        }
      } else {
        ctx.fillStyle = '#0c1018';
      }

      const cx = x + cellPx * 0.5;
      const cy = y + cellPx * 0.5;
      // bit 0 -> '/' (-45 deg), bit 1 -> '\' (+45 deg)
      const angle = cell.orientationBit === 0 ? -Math.PI / 4 : Math.PI / 4;

      ctx.beginPath();
      ctx.ellipse(cx, cy, rx, ry, angle, 0, Math.PI * 2);
      ctx.fill();
    }
  }
}

/** Generates a resolution-independent vector SVG string for razor-sharp laser printing & report figures */
export function renderSdmqrToSVG(code: SdmqrCode, options: RenderOptions = {}): string {
  const quietCells = options.quietCells ?? 4;
  const overlay = options.showOrientationOverlay ?? false;
  const plain = options.plainSquareMode ?? false;

  const totalCells = code.gridSize + quietCells * 2;
  const rx = code.ellipseMajor.toFixed(4);
  const ry = code.ellipseMinor.toFixed(4);

  const parts: string[] = [
    `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${totalCells} ${totalCells}" width="${totalCells * 12}" height="${totalCells * 12}" shape-rendering="geometricPrecision">`,
    `<rect width="${totalCells}" height="${totalCells}" fill="#ffffff"/>`,
  ];

  for (let r = 0; r < code.gridSize; r++) {
    const y = r + quietCells;
    for (let c = 0; c < code.gridSize; c++) {
      const cell = code.cells[r * code.gridSize + c];
      if (!cell.isDark) continue;
      const x = c + quietCells;

      if (cell.isFunction || plain || cell.orientationBit === -1) {
        parts.push(`<rect x="${x}" y="${y}" width="1.02" height="1.02" fill="#0c1018"/>`);
      } else {
        const cx = (x + 0.5).toFixed(2);
        const cy = (y + 0.5).toFixed(2);
        const deg = cell.orientationBit === 0 ? -45 : 45;
        let fill = '#0c1018';
        if (overlay) {
          fill = cell.streamIndex < 0 ? '#475569' : cell.orientationBit === 0 ? '#1d4ed8' : '#ea580c';
        }
        parts.push(
          `<ellipse cx="${cx}" cy="${cy}" rx="${rx}" ry="${ry}" transform="rotate(${deg} ${cx} ${cy})" fill="${fill}"/>`
        );
      }
    }
  }

  parts.push('</svg>');
  return parts.join('\n');
}

/**
 * Renders an A4-proportioned 2x2 comparison print sheet containing all 4 Qshing Attack Test Cases
 * (Activity #5) so students can print it once and shoot all 4 cases with a smartphone!
 */
export function renderFourCasePrintSheet(
  cases: FourAttackCasesResult,
  canvas: HTMLCanvasElement
): void {
  const W = 1600;
  const H = 2120;
  canvas.width = W;
  canvas.height = H;
  const ctx = canvas.getContext('2d');
  if (!ctx) return;

  ctx.fillStyle = '#ffffff';
  ctx.fillRect(0, 0, W, H);

  // Header
  const modeInfo = HAMMING_MODES[cases.normal.hammingMode];
  ctx.fillStyle = '#0f172a';
  ctx.font = 'bold 34px "Pretendard", "Malgun Gothic", sans-serif';
  ctx.fillText('SDMQR 큐싱 방지 진위 판별 — 4종 테스트 인쇄 시트', 70, 82);

  ctx.fillStyle = '#475569';
  ctx.font = '20px "Pretendard", "Malgun Gothic", sans-serif';
  ctx.fillText(
    `오류정정: ${modeInfo.label}  |  QR v${cases.normal.qrVersion} (${cases.normal.gridSize}×${cases.normal.gridSize})  |  권장 인쇄 폭: 약 ${cases.normal.recommendedPrintMm} mm  |  KeyID: 0x${cases.normal.keyId.toString(16).padStart(2, '0').toUpperCase()}`,
    70,
    120
  );

  ctx.strokeStyle = '#cbd5e1';
  ctx.lineWidth = 2;
  ctx.beginPath();
  ctx.moveTo(70, 142);
  ctx.lineTo(W - 70, 142);
  ctx.stroke();

  const items = [
    {
      title: '① 정상 QR (AUTHENTIC)',
      subtitle: '공식 주소 + 공식 개인키 서명',
      accent: '#15803d',
      code: cases.normal,
    },
    {
      title: '② 주소 변조 QR (TAMPERED URL)',
      subtitle: '피싱 주소 + 기존 공식 서명 재사용',
      accent: '#b91c1c',
      code: cases.tamperedUrl,
    },
    {
      title: '③ 서명 위조/손상 QR (CORRUPTED SIG)',
      subtitle: '공식 주소 + 위조/손상된 타원 서명',
      accent: '#c2410c',
      code: cases.corruptedSig,
    },
    {
      title: '④ 다른 키 서명 QR (UNTRUSTED KEY)',
      subtitle: '공식 주소 + 공격자(미등록) 개인키 서명',
      accent: '#7c3aed',
      code: cases.wrongKey,
    },
  ];

  const cardW = 700;
  const cardH = 880;
  const startX = 70;
  const startY = 175;
  const gapX = 60;
  const gapY = 55;

  const tmpCanvas = document.createElement('canvas');

  items.forEach((item, idx) => {
    const col = idx % 2;
    const row = Math.floor(idx / 2);
    const x = startX + col * (cardW + gapX);
    const y = startY + row * (cardH + gapY);

    ctx.strokeStyle = '#cbd5e1';
    ctx.lineWidth = 2;
    ctx.strokeRect(x, y, cardW, cardH);

    // Top badge strip
    ctx.fillStyle = item.accent;
    ctx.fillRect(x, y, cardW, 12);

    ctx.fillStyle = '#0f172a';
    ctx.font = 'bold 26px "Pretendard", "Malgun Gothic", sans-serif';
    ctx.fillText(item.title, x + 28, y + 58);

    ctx.fillStyle = '#475569';
    ctx.font = '19px "Pretendard", "Malgun Gothic", sans-serif';
    ctx.fillText(item.subtitle, x + 28, y + 90);

    // Draw QR centered
    renderSdmqrToCanvas(item.code, tmpCanvas, {
      targetPx: 620,
      quietCells: 4,
      showOrientationOverlay: false,
    });
    const qrX = x + Math.round((cardW - tmpCanvas.width) / 2);
    const qrY = y + 118;
    ctx.drawImage(tmpCanvas, qrX, qrY);

    // Footer metadata
    ctx.fillStyle = '#334155';
    ctx.font = '17px monospace';
    const urlTrim = item.code.url.length > 48 ? item.code.url.slice(0, 45) + '...' : item.code.url;
    ctx.fillText(`URL: ${urlTrim}`, x + 28, y + cardH - 56);
    ctx.fillStyle = '#64748b';
    ctx.font = '16px monospace';
    ctx.fillText(
      `v${item.code.qrVersion} (${item.code.gridSize}x${item.code.gridSize}) · KeyID 0x${item.code.keyId.toString(16).padStart(2, '0').toUpperCase()} · ${item.code.usedEllipseBits}/${item.code.totalDataDarkModules} bits`,
      x + 28,
      y + cardH - 26
    );
  });

  // Bottom instruction
  ctx.fillStyle = '#64748b';
  ctx.font = '18px "Pretendard", "Malgun Gothic", sans-serif';
  ctx.fillText(
    '촬영 팁: 인쇄 시 배율 100% 권장 · 스마트폰을 QR에서 12~20 cm 거리에 두고 초점이 맞은 상태에서 촬영하세요.',
    70,
    H - 28
  );
}
