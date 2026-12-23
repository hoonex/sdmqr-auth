import React, { useEffect, useRef, useState } from 'react';
import {
  generateFourAttackCases,
  generateSdmqr,
  HAMMING_MODE_LIST,
  HAMMING_MODES,
  renderFourCasePrintSheet,
  renderSdmqrToCanvas,
  renderSdmqrToRawImage,
  renderSdmqrToSVG,
  type AttackScenario,
  type HammingMode,
  type KeyPairInfo,
  type QrEccLevel,
  type RawImage,
  type SdmqrCode,
} from '../sdmqr';

interface GenerateTabProps {
  officialKey: KeyPairInfo;
  attackerKey: KeyPairInfo;
  onRegenerateOfficialKey: () => void;
  onResetDefaultKeys: () => void;
  scenario: AttackScenario;
  setScenario: (s: AttackScenario) => void;
  authenticUrl: string;
  setAuthenticUrl: (v: string) => void;
  phishingUrl: string;
  setPhishingUrl: (v: string) => void;
  hammingMode: HammingMode;
  setHammingMode: (m: HammingMode) => void;
  qrEcc: QrEccLevel;
  setQrEcc: (e: QrEccLevel) => void;
  interleave: boolean;
  setInterleave: (v: boolean) => void;
  onSendToVerifier: (img: RawImage, label: string, scenario: AttackScenario | 'unknown') => void;
}

const SCENARIO_LIST: {
  id: AttackScenario;
  title: string;
  sub: string;
  tone: string;
}[] = [
  { id: 'normal', title: '정상 QR', sub: '공식 URL · 공식 키 서명', tone: 'is-ok' },
  { id: 'tampered_url', title: '주소 변조', sub: '피싱 URL · 기존 서명 재사용', tone: 'is-bad' },
  {
    id: 'corrupted_sig',
    title: '서명 위조',
    sub: '공식 URL · 위조 64B 서명(해밍 부호화)',
    tone: 'is-warn',
  },
  { id: 'wrong_key', title: '다른 키 서명', sub: '공식 URL · 공격자 키 서명', tone: 'is-purple' },
];

async function copyTextSafe(text: string): Promise<boolean> {
  try {
    if (navigator.clipboard && window.isSecureContext) {
      await navigator.clipboard.writeText(text);
      return true;
    }
  } catch {
    // Fallback below
  }
  try {
    const ta = document.createElement('textarea');
    ta.value = text;
    ta.style.position = 'fixed';
    ta.style.opacity = '0';
    document.body.appendChild(ta);
    ta.select();
    document.execCommand('copy');
    document.body.removeChild(ta);
    return true;
  } catch {
    return false;
  }
}

export const GenerateTab: React.FC<GenerateTabProps> = ({
  officialKey,
  attackerKey,
  onRegenerateOfficialKey,
  onResetDefaultKeys,
  scenario,
  setScenario,
  authenticUrl,
  setAuthenticUrl,
  phishingUrl,
  setPhishingUrl,
  hammingMode,
  setHammingMode,
  qrEcc,
  setQrEcc,
  interleave,
  setInterleave,
  onSendToVerifier,
}) => {
  const [showOverlay, setShowOverlay] = useState(false);
  const [plainSquare, setPlainSquare] = useState(false);
  const [lightboxOpen, setLightboxOpen] = useState(false);
  const [copiedPub, setCopiedPub] = useState(false);
  const [printingSheet, setPrintingSheet] = useState(false);
  const [code, setCode] = useState<SdmqrCode | null>(null);
  const [error, setError] = useState<string | null>(null);

  const canvasRef = useRef<HTMLCanvasElement | null>(null);
  const lightboxCanvasRef = useRef<HTMLCanvasElement | null>(null);

  useEffect(() => {
    let cancelled = false;
    (async () => {
      try {
        setError(null);
        const url = (scenario === 'tampered_url' ? phishingUrl : authenticUrl).trim();
        const signUrl = (scenario === 'tampered_url' ? authenticUrl : url).trim();
        if (!url) {
          if (!cancelled) {
            setCode(null);
            setError('QR에 담을 URL을 입력해주세요.');
          }
          return;
        }
        const privHex =
          scenario === 'wrong_key' ? attackerKey.privateKeyHex : officialKey.privateKeyHex;

        const generated = await generateSdmqr({
          url,
          signUrlOverride: signUrl || url,
          privateKeyHex: privHex,
          hammingMode,
          qrEcc,
          interleave,
          forgeInvalidSignature: scenario === 'corrupted_sig',
          scenario,
        });
        if (!cancelled) setCode(generated);
      } catch (e) {
        if (!cancelled) {
          setCode(null);
          setError(e instanceof Error ? e.message : String(e));
        }
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [
    authenticUrl,
    phishingUrl,
    scenario,
    hammingMode,
    qrEcc,
    interleave,
    officialKey,
    attackerKey,
  ]);

  useEffect(() => {
    if (!canvasRef.current) return;
    if (!code) {
      const ctx = canvasRef.current.getContext('2d');
      if (ctx) ctx.clearRect(0, 0, canvasRef.current.width, canvasRef.current.height);
      return;
    }
    renderSdmqrToCanvas(code, canvasRef.current, {
      targetPx: 840,
      quietCells: 4,
      showOrientationOverlay: showOverlay,
      plainSquareMode: plainSquare,
    });
  }, [code, showOverlay, plainSquare]);

  useEffect(() => {
    if (!lightboxOpen || !code || !lightboxCanvasRef.current) return;
    renderSdmqrToCanvas(code, lightboxCanvasRef.current, {
      targetPx: 1120,
      quietCells: 4,
      showOrientationOverlay: false,
      plainSquareMode: plainSquare,
    });
  }, [lightboxOpen, code, plainSquare]);

  useEffect(() => {
    if (!lightboxOpen) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setLightboxOpen(false);
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [lightboxOpen]);

  const handleCopyPublicKey = async () => {
    const ok = await copyTextSafe(officialKey.publicKeyHex);
    if (ok) {
      setCopiedPub(true);
      setTimeout(() => setCopiedPub(false), 1600);
    }
  };

  const handleDownloadPng = () => {
    if (!code) return;
    const tmp = document.createElement('canvas');
    renderSdmqrToCanvas(code, tmp, {
      targetPx: 1400,
      quietCells: 4,
      showOrientationOverlay: showOverlay,
      plainSquareMode: plainSquare,
    });
    const link = document.createElement('a');
    link.download = `sdmqr-${scenario}-${hammingMode}-v${code.qrVersion}.png`;
    link.href = tmp.toDataURL('image/png');
    link.click();
  };

  const handleDownloadSvg = () => {
    if (!code) return;
    const svg = renderSdmqrToSVG(code, {
      quietCells: 4,
      showOrientationOverlay: showOverlay,
      plainSquareMode: plainSquare,
    });
    const blob = new Blob([svg], { type: 'image/svg+xml;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.download = `sdmqr-${scenario}-${hammingMode}-v${code.qrVersion}.svg`;
    link.href = url;
    link.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  };

  const handleDownloadFourCaseSheet = async () => {
    if (!authenticUrl.trim() || !phishingUrl.trim()) {
      setError('4종 인쇄 시트를 만들려면 공식 URL과 변조 URL을 모두 입력해주세요.');
      return;
    }
    setPrintingSheet(true);
    try {
      const cases = await generateFourAttackCases({
        authenticUrl: authenticUrl.trim(),
        phishingUrl: phishingUrl.trim(),
        officialPrivateKeyHex: officialKey.privateKeyHex,
        attackerPrivateKeyHex: attackerKey.privateKeyHex,
        hammingMode,
        qrEcc,
        interleave,
      });
      const sheetCanvas = document.createElement('canvas');
      renderFourCasePrintSheet(cases, sheetCanvas);
      const link = document.createElement('a');
      link.download = `sdmqr-4cases-sheet-${hammingMode}.png`;
      link.href = sheetCanvas.toDataURL('image/png');
      link.click();
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setPrintingSheet(false);
    }
  };

  const handleDirectVerify = () => {
    if (!code) return;
    const raw = renderSdmqrToRawImage(code, {
      cellPx: 16,
      quietCells: 4,
      showOrientationOverlay: false,
      plainSquareMode: plainSquare,
    });
    const tag = plainSquare
      ? '일반 사각형 QR'
      : SCENARIO_LIST.find((s) => s.id === scenario)?.title ?? scenario;
    onSendToVerifier(raw, tag, plainSquare ? 'unknown' : scenario);
  };

  const modeInfo = HAMMING_MODES[hammingMode];
  const activeScenarioMeta = SCENARIO_LIST.find((s) => s.id === scenario);

  return (
    <>
      <div className="split">
        {/* Left: Controls */}
        <div className="stack">
          <section className="surface stack-sm">
            <div>
              <h2 className="section-title">테스트 시나리오</h2>
              <p className="section-sub">정상 QR과 3가지 위조·공격 사례를 전환해 생성합니다.</p>
            </div>

            <div className="choice-grid-2">
              {SCENARIO_LIST.map((s) => (
                <button
                  key={s.id}
                  type="button"
                  className={`choice ${scenario === s.id ? s.tone : ''}`}
                  onClick={() => {
                    setScenario(s.id);
                    setPlainSquare(false);
                  }}
                >
                  <span className="choice-title">{s.title}</span>
                  <span className="choice-sub">{s.sub}</span>
                </button>
              ))}
            </div>
          </section>

          <section className="surface stack">
            <div className="field">
              <div className="field-head">
                <span>공식 URL</span>
                <span className="mono">{authenticUrl.length}자</span>
              </div>
              <input
                className="input mono"
                  aria-label="공식 URL"
                value={authenticUrl}
                onChange={(e) => setAuthenticUrl(e.target.value)}
                placeholder="https://school.example.kr/notice/verify?id=2026"
              />
            </div>

            <div className="field">
              <div className="field-head">
                <span>변조(피싱) URL</span>
                <span className="mono">{phishingUrl.length}자</span>
              </div>
              <input
                className="input mono"
                  aria-label="변조(피싱) URL"
                value={phishingUrl}
                onChange={(e) => setPhishingUrl(e.target.value)}
                placeholder="https://schoo1-phish.bad/login?id=2026"
              />
            </div>

            <div className="well stack-sm">
              <div className="field-head">
                <span>
                  공식 공개키{' '}
                  <span className="mono">
                    0x{officialKey.keyId.toString(16).padStart(2, '0').toUpperCase()}
                  </span>
                </span>
                <div className="actions">
                  <button type="button" className="btn btn-sm" onClick={handleCopyPublicKey}>
                    {copiedPub ? '복사됨' : '복사'}
                  </button>
                  <button type="button" className="btn btn-sm" onClick={onRegenerateOfficialKey}>
                    새 키
                  </button>
                  <button type="button" className="btn btn-sm" onClick={onResetDefaultKeys}>
                    기본 키
                  </button>
                </div>
              </div>
              <div
                className="mono"
                style={{ fontSize: '0.74rem', wordBreak: 'break-all', color: '#4b5563' }}
              >
                {officialKey.publicKeyHex}
              </div>
            </div>
          </section>

          <section className="surface stack">
            <div>
              <h2 className="section-title">해밍 오류정정</h2>
              <p className="section-sub">{modeInfo.description}</p>
            </div>

            <div className="choice-grid-3">
              {HAMMING_MODE_LIST.map((m) => (
                <button
                  key={m.id}
                  type="button"
                  className={`choice ${hammingMode === m.id ? 'is-active' : ''}`}
                  onClick={() => setHammingMode(m.id)}
                >
                  <span className="choice-title">{m.shortLabel}</span>
                  <span className="choice-sub">부호율 {(m.codeRate * 100).toFixed(0)}%</span>
                </button>
              ))}
            </div>

            <div className="options-row">
              <label className="check-opt">
                <input
                  type="checkbox"
                  checked={interleave}
                  onChange={(e) => setInterleave(e.target.checked)}
                />
                블록 인터리빙
              </label>

              <label className="check-opt">
                <span>QR ECC</span>
                <select
                  className="select"
                  style={{ width: 'auto', padding: '6px 10px', fontSize: '0.82rem' }}
                  value={qrEcc}
                  onChange={(e) => setQrEcc(e.target.value as QrEccLevel)}
                >
                  <option value="L">L (7%)</option>
                  <option value="M">M (15%)</option>
                  <option value="Q">Q (25%)</option>
                  <option value="H">H (30%)</option>
                </select>
              </label>
            </div>
          </section>
        </div>

        {/* Right: Preview */}
        <div className="stack">
          <section className="surface stack">
            <div className="section-head">
              <div>
                <h2 className="section-title">
                  {plainSquare ? '일반 사각형 QR' : activeScenarioMeta?.title ?? 'SDMQR'}
                </h2>
                <p className="section-sub">
                  표준 ISO 기능 패턴 유지 (jsQR 판독 테스트 통과 · 실제 폰 기본 카메라 인식 여부는 직접 촬영해 기록하세요)
                </p>
              </div>
              <button
                type="button"
                className="btn btn-sm"
                onClick={() => setLightboxOpen(true)}
                disabled={!code}
              >
                확대 보기
              </button>
            </div>

            {error && (
              <div className="verdict verdict-SIGNATURE_MISMATCH">
                <p className="verdict-desc">{error}</p>
              </div>
            )}

            <div className="qr-stage">
              <div className="qr-paper">
                <canvas
                  ref={canvasRef}
                  className="qr-canvas"
                  role="img"
                  aria-label="생성된 SDMQR 미리보기"
                />
              </div>

              <div className="options-row">
                <label className="check-opt">
                  <input
                    type="checkbox"
                    checked={showOverlay}
                    onChange={(e) => setShowOverlay(e.target.checked)}
                  />
                  타원 방향 색 표시
                </label>
                <label className="check-opt">
                  <input
                    type="checkbox"
                    checked={plainSquare}
                    onChange={(e) => setPlainSquare(e.target.checked)}
                  />
                  일반 사각형 대조군
                </label>
              </div>

              {showOverlay && !plainSquare && (
                <div className="legend">
                  <span className="legend-item">
                    <span className="dot" style={{ background: '#1d4ed8' }} />
                    0 (<code>/</code>)
                  </span>
                  <span className="legend-item">
                    <span className="dot" style={{ background: '#ea580c' }} />
                    1 (<code>\</code>)
                  </span>
                  <span className="legend-item">
                    <span className="dot" style={{ background: '#475569' }} />
                    여유 칸
                  </span>
                  <span className="legend-item">
                    <span className="dot" style={{ background: '#0c1018' }} />
                    고정 패턴
                  </span>
                </div>
              )}
            </div>

            {code && (
              <>
                <div className="metrics">
                  <div className="metric">
                    <div className="metric-k">QR 버전 · 격자</div>
                    <div className="metric-v mono">
                      v{code.qrVersion} ({code.gridSize}×{code.gridSize})
                    </div>
                  </div>
                  <div className="metric">
                    <div className="metric-k">타원 사용 비트</div>
                    <div className="metric-v mono">
                      {code.usedEllipseBits}/{code.totalDataDarkModules}b
                    </div>
                  </div>
                  <div className="metric">
                    <div className="metric-k">보조 채널 점유율</div>
                    <div className="metric-v mono">{code.utilizationPct.toFixed(1)}%</div>
                  </div>
                  <div className="metric">
                    <div className="metric-k">KeyID</div>
                    <div className="metric-v mono">
                      0x{code.keyId.toString(16).padStart(2, '0').toUpperCase()}
                    </div>
                  </div>
                </div>

                <div className="well kv-list">
                  <div className="kv-row">
                    <span className="kv-label">QR URL</span>
                    <span className="kv-val mono">{code.url}</span>
                  </div>
                  <div className="kv-row">
                    <span className="kv-label">서명 대상</span>
                    <span className="kv-val mono">{code.signedUrl}</span>
                  </div>
                  <div className="kv-row">
                    <span className="kv-label">
                      {scenario === 'corrupted_sig' ? '위조 서명 (64B)' : 'Ed25519 서명'}
                    </span>
                    <span className="kv-val mono">{code.signatureHex.slice(0, 32)}…</span>
                  </div>
                </div>

                <div className="actions">
                  <button type="button" className="btn btn-dark" onClick={handleDirectVerify}>
                    바로 검증하기
                  </button>
                  <button type="button" className="btn" onClick={handleDownloadPng}>
                    PNG
                  </button>
                  <button type="button" className="btn" onClick={handleDownloadSvg}>
                    SVG
                  </button>
                  <button
                    type="button"
                    className="btn"
                    onClick={handleDownloadFourCaseSheet}
                    disabled={printingSheet}
                  >
                    {printingSheet ? '시트 생성 중...' : '4종 A4 인쇄 시트'}
                  </button>
                </div>
              </>
            )}
          </section>
        </div>
      </div>

      {lightboxOpen && code && (
        <div className="lightbox" onClick={() => setLightboxOpen(false)}>
          <div className="lightbox-bar" onClick={(e) => e.stopPropagation()}>
            <div>
              <strong>
                {activeScenarioMeta?.title} · {modeInfo.shortLabel} · v{code.qrVersion} (
                {code.gridSize}×{code.gridSize})
              </strong>
              <div style={{ fontSize: '0.8rem', color: '#646e7f' }}>
                화면 QR 한 변 길이(mm)와 촬영 거리(cm)를 측정해 검증 후 기록표에 남겨보세요
              </div>
            </div>
            <button
              type="button"
              className="btn btn-dark btn-sm"
              onClick={() => setLightboxOpen(false)}
            >
              닫기
            </button>
          </div>
          <div className="lightbox-paper" onClick={(e) => e.stopPropagation()}>
            <canvas
              ref={lightboxCanvasRef}
              className="lightbox-canvas"
              role="img"
              aria-label="확대된 SDMQR 미리보기"
            />
          </div>
        </div>
      )}
    </>
  );
};
