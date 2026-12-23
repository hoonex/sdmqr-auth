import React, { useEffect, useRef, useState } from 'react';
import {
  Check,
  Copy,
  Download,
  Eye,
  KeyRound,
  Maximize2,
  Printer,
  RefreshCw,
  ScanLine,
  ShieldAlert,
  ShieldCheck,
  X,
} from 'lucide-react';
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
  authenticUrl: string;
  setAuthenticUrl: (v: string) => void;
  phishingUrl: string;
  setPhishingUrl: (v: string) => void;
  hammingMode: HammingMode;
  setHammingMode: (m: HammingMode) => void;
  onSendToVerifier: (img: RawImage, label: string, scenario: AttackScenario) => void;
}

const SCENARIO_META: {
  id: AttackScenario;
  title: string;
  sub: string;
  activeClass: string;
}[] = [
  {
    id: 'normal',
    title: '① 정상 QR',
    sub: '공식 주소 + 공식 개인키 서명',
    activeClass: 'active-normal',
  },
  {
    id: 'tampered_url',
    title: '② 주소 변조 QR',
    sub: '피싱 주소 + 기존 공식 서명 재사용',
    activeClass: 'active-tampered',
  },
  {
    id: 'corrupted_sig',
    title: '③ 서명 위조/손상 QR',
    sub: '공식 주소 + 잘못된 타원 서명',
    activeClass: 'active-corrupted',
  },
  {
    id: 'wrong_key',
    title: '④ 다른 키 서명 QR',
    sub: '공식 주소 + 공격자 개인키 서명',
    activeClass: 'active-wrongkey',
  },
];

export const GenerateTab: React.FC<GenerateTabProps> = ({
  officialKey,
  attackerKey,
  onRegenerateOfficialKey,
  onResetDefaultKeys,
  authenticUrl,
  setAuthenticUrl,
  phishingUrl,
  setPhishingUrl,
  hammingMode,
  setHammingMode,
  onSendToVerifier,
}) => {
  const [scenario, setScenario] = useState<AttackScenario>('normal');
  const [qrEcc, setQrEcc] = useState<QrEccLevel>('M');
  const [interleave, setInterleave] = useState(true);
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
        const url = scenario === 'tampered_url' ? phishingUrl : authenticUrl;
        const signUrlOverride = scenario === 'tampered_url' ? authenticUrl : undefined;
        const privHex =
          scenario === 'wrong_key' ? attackerKey.privateKeyHex : officialKey.privateKeyHex;
        const corruptBits = scenario === 'corrupted_sig' ? 120 : 0;

        const generated = await generateSdmqr({
          url: url || 'https://example.org',
          signUrlOverride,
          privateKeyHex: privHex,
          hammingMode,
          qrEcc,
          interleave,
          corruptSignatureBits: corruptBits,
          scenario,
        });
        if (!cancelled) setCode(generated);
      } catch (e) {
        if (!cancelled) setError(e instanceof Error ? e.message : String(e));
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
    if (!code || !canvasRef.current) return;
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

  const handleCopyPublicKey = async () => {
    await navigator.clipboard.writeText(officialKey.publicKeyHex);
    setCopiedPub(true);
    setTimeout(() => setCopiedPub(false), 1600);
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
    setPrintingSheet(true);
    try {
      const cases = await generateFourAttackCases({
        authenticUrl,
        phishingUrl,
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
      ? '일반 사각형 QR (비교용)'
      : SCENARIO_META.find((s) => s.id === scenario)?.title ?? scenario;
    onSendToVerifier(raw, tag, scenario);
  };

  const modeInfo = HAMMING_MODES[hammingMode];

  return (
    <>
      <div className="two-col">
        {/* Left Control Column */}
        <div className="stack">
          {/* 4-Case Scenario Selector (Activity #5) */}
          <div className="card">
            <div className="card-header">
              <div>
                <h2 className="card-title">
                  {scenario === 'normal' ? (
                    <ShieldCheck size={18} color="#059669" />
                  ) : (
                    <ShieldAlert size={18} color="#dc2626" />
                  )}
                  활동 5 · 4종 큐싱 진위 테스트 시나리오
                </h2>
                <p className="card-desc">
                  정상 QR과 3가지 위조/공격 QR을 선택해 생성하고, 스마트폰으로 촬영해 구분 여부를 확인합니다.
                </p>
              </div>
            </div>

            <div className="scenario-grid">
              {SCENARIO_META.map((s) => (
                <button
                  key={s.id}
                  type="button"
                  className={`scenario-btn ${scenario === s.id ? s.activeClass : ''}`}
                  onClick={() => {
                    setScenario(s.id);
                    setPlainSquare(false);
                  }}
                >
                  <span className="scenario-title">{s.title}</span>
                  <span className="scenario-sub">{s.sub}</span>
                </button>
              ))}
            </div>
          </div>

          {/* URL & Key Inputs */}
          <div className="card stack">
            <div className="field">
              <label className="field-label">
                <span>공식 URL (정상 QR 및 전자서명 원본)</span>
                <span className="mono">{authenticUrl.length} chars</span>
              </label>
              <input
                className="input mono"
                value={authenticUrl}
                onChange={(e) => setAuthenticUrl(e.target.value)}
                placeholder="https://school.example.kr/notice/verify?id=2026"
              />
            </div>

            <div className="field">
              <label className="field-label">
                <span>피싱/변조 URL (사례 ② 주소 변조 테스트용)</span>
                <span className="mono">{phishingUrl.length} chars</span>
              </label>
              <input
                className="input mono"
                value={phishingUrl}
                onChange={(e) => setPhishingUrl(e.target.value)}
                placeholder="https://schoo1-phish.bad/login?id=2026"
              />
            </div>

            {/* Keys summary */}
            <div className="key-box">
              <div className="field-label">
                <span style={{ display: 'inline-flex', alignItems: 'center', gap: 5 }}>
                  <KeyRound size={14} /> 공식 기관 Ed25519 공개키 (KeyID:{' '}
                  <strong className="mono">
                    0x{officialKey.keyId.toString(16).padStart(2, '0').toUpperCase()}
                  </strong>
                  )
                </span>
                <div className="btn-row">
                  <button type="button" className="btn btn-sm" onClick={handleCopyPublicKey}>
                    {copiedPub ? <Check size={13} /> : <Copy size={13} />}
                    {copiedPub ? '복사됨' : '공개키 복사'}
                  </button>
                  <button type="button" className="btn btn-sm" onClick={onRegenerateOfficialKey}>
                    <RefreshCw size={13} /> 새 키 발급
                  </button>
                  <button type="button" className="btn btn-sm" onClick={onResetDefaultKeys}>
                    기본 키
                  </button>
                </div>
              </div>
              <div className="key-hex mono">{officialKey.publicKeyHex}</div>
              <div style={{ fontSize: '0.73rem', color: '#64748b' }}>
                기본 키를 유지하면 PC와 스마트폰에서 앱을 열 때 동일한 공식 공개키가 자동 동기화됩니다.
                (공격자 KeyID:{' '}
                <span className="mono">
                  0x{attackerKey.keyId.toString(16).padStart(2, '0').toUpperCase()}
                </span>
                )
              </div>
            </div>
          </div>

          {/* Hamming ECC Selector (Activity #4) */}
          <div className="card stack">
            <div>
              <h2 className="card-title">활동 4 · 해밍코드 오류정정 방식 선택</h2>
              <p className="card-desc">
                타원 방향에 담는 512비트 Ed25519 전자서명에 적용할 해밍코드를 바꾸며 QR 크기와 안정성을 비교합니다.
              </p>
            </div>

            <div className="mode-grid">
              {HAMMING_MODE_LIST.map((m) => (
                <button
                  key={m.id}
                  type="button"
                  className={`mode-btn ${hammingMode === m.id ? 'active' : ''}`}
                  onClick={() => setHammingMode(m.id)}
                >
                  <span className="mode-name">{m.shortLabel}</span>
                  <span className="mode-meta">부호율 {(m.codeRate * 100).toFixed(0)}%</span>
                </button>
              ))}
            </div>

            <div className="callout">{modeInfo.description}</div>

            <div className="toggle-row">
              <label className="checkbox-label">
                <input
                  type="checkbox"
                  checked={interleave}
                  onChange={(e) => setInterleave(e.target.checked)}
                />
                블록 인터리빙 (국소 얼룩·긁힘 분산)
              </label>

              <label className="checkbox-label">
                <span>QR 기본 ECC:</span>
                <select
                  className="select"
                  style={{ width: 'auto', padding: '5px 10px' }}
                  value={qrEcc}
                  onChange={(e) => setQrEcc(e.target.value as QrEccLevel)}
                >
                  <option value="L">L (7%)</option>
                  <option value="M">M (15%, 권장)</option>
                  <option value="Q">Q (25%)</option>
                  <option value="H">H (30%)</option>
                </select>
              </label>
            </div>
          </div>
        </div>

        {/* Right Live Preview Column */}
        <div className="stack">
          <div className="card stack">
            <div className="card-header" style={{ marginBottom: 0 }}>
              <div>
                <h2 className="card-title">SDMQR 실시간 출력 (일반 QR 앱 100% 호환)</h2>
                <p className="card-desc">
                  기본 카메라 앱으로 찍으면 평소처럼 URL만 열리고, 검증 탭에서 찍으면 타원 방향 서명까지 판독합니다.
                </p>
              </div>
              <button
                type="button"
                className="btn btn-soft btn-sm"
                onClick={() => setLightboxOpen(true)}
                disabled={!code}
              >
                <Maximize2 size={14} /> 폰 촬영 확대
              </button>
            </div>

            {error && <div className="verdict-banner verdict-SIGNATURE_MISMATCH">{error}</div>}

            <div className="qr-stage">
              <div className="qr-paper">
                <canvas ref={canvasRef} className="qr-canvas" />
              </div>

              <div className="toggle-row">
                <label className="checkbox-label">
                  <input
                    type="checkbox"
                    checked={showOverlay}
                    onChange={(e) => setShowOverlay(e.target.checked)}
                  />
                  <Eye size={15} /> 타원 방향 컬러 시각화
                </label>
                <label className="checkbox-label">
                  <input
                    type="checkbox"
                    checked={plainSquare}
                    onChange={(e) => setPlainSquare(e.target.checked)}
                  />
                  일반 사각형 QR 대조군 보기
                </label>
              </div>

              {showOverlay && !plainSquare && (
                <div className="legend-strip">
                  <span className="legend-dot">
                    <span className="swatch" style={{ background: '#1d4ed8' }} />
                    방향 0 (<code>/</code>)
                  </span>
                  <span className="legend-dot">
                    <span className="swatch" style={{ background: '#ea580c' }} />
                    방향 1 (<code>\</code>)
                  </span>
                  <span className="legend-dot">
                    <span className="swatch" style={{ background: '#475569' }} />
                    여유 패딩 타원
                  </span>
                  <span className="legend-dot">
                    <span className="swatch" style={{ background: '#0c1018' }} />
                    ISO 기능 패턴(고정 사각형)
                  </span>
                </div>
              )}
            </div>

            {code && (
              <>
                <div className="metrics-grid">
                  <div className="metric-box">
                    <div className="metric-label">QR 버전 / 격자</div>
                    <div className="metric-val mono">
                      v{code.qrVersion} ({code.gridSize}×{code.gridSize})
                    </div>
                  </div>
                  <div className="metric-box">
                    <div className="metric-label">권장 인쇄 크기</div>
                    <div className="metric-val mono">약 {code.recommendedPrintMm} mm</div>
                  </div>
                  <div className="metric-box">
                    <div className="metric-label">타원 비트 사용</div>
                    <div className="metric-val mono">
                      {code.usedEllipseBits}/{code.totalDataDarkModules}b
                    </div>
                  </div>
                  <div className="metric-box">
                    <div className="metric-label">서명 KeyID</div>
                    <div className="metric-val mono">
                      0x{code.keyId.toString(16).padStart(2, '0').toUpperCase()}
                    </div>
                  </div>
                </div>

                <div className="key-box">
                  <div className="field-label">
                    <span>실제 QR URL</span>
                    <span className="mono">{code.url}</span>
                  </div>
                  <div className="field-label">
                    <span>서명 대상 URL</span>
                    <span className="mono">{code.signedUrl}</span>
                  </div>
                  <div className="field-label">
                    <span>Ed25519 서명 (64B)</span>
                    <span className="mono">{code.signatureHex.slice(0, 32)}…</span>
                  </div>
                </div>

                <div className="btn-row">
                  <button type="button" className="btn btn-primary" onClick={handleDirectVerify}>
                    <ScanLine size={15} /> 즉시 검증 탭으로 테스트
                  </button>
                  <button type="button" className="btn" onClick={handleDownloadPng}>
                    <Download size={15} /> PNG 저장
                  </button>
                  <button type="button" className="btn" onClick={handleDownloadSvg}>
                    <Download size={15} /> 벡터 SVG (인쇄용)
                  </button>
                  <button
                    type="button"
                    className="btn btn-emerald"
                    onClick={handleDownloadFourCaseSheet}
                    disabled={printingSheet}
                  >
                    <Printer size={15} />
                    {printingSheet ? '생성 중...' : '4종 비교 A4 시트 저장'}
                  </button>
                </div>
              </>
            )}
          </div>
        </div>
      </div>

      {/* AE-safe bright fullscreen lightbox for shooting PC screen with smartphone */}
      {lightboxOpen && code && (
        <div className="lightbox-backdrop" onClick={() => setLightboxOpen(false)}>
          <div
            style={{
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'space-between',
              width: 'min(92vw, 604px)',
            }}
            onClick={(e) => e.stopPropagation()}
          >
            <div>
              <strong style={{ fontSize: '1rem' }}>
                {SCENARIO_META.find((s) => s.id === scenario)?.title} · {modeInfo.shortLabel} · QR v
                {code.qrVersion}
              </strong>
              <div style={{ fontSize: '0.82rem', color: '#475569' }}>
                스마트폰을 15~22 cm 거리에 두고 초점이 또렷하게 맞은 상태에서 스캔/촬영하세요
              </div>
            </div>
            <button type="button" className="btn" onClick={() => setLightboxOpen(false)}>
              <X size={16} /> 닫기
            </button>
          </div>
          <div className="lightbox-paper" onClick={(e) => e.stopPropagation()}>
            <canvas ref={lightboxCanvasRef} className="lightbox-canvas" />
          </div>
        </div>
      )}
    </>
  );
};
