import React, { useCallback, useEffect, useRef, useState } from 'react';
import {
  AlertTriangle,
  Camera,
  CameraOff,
  CheckCircle2,
  ClipboardCheck,
  ExternalLink,
  HelpCircle,
  ImagePlus,
  KeyRound,
  PlusCircle,
  ShieldAlert,
  ShieldCheck,
  ShieldOff,
  Sparkles,
} from 'lucide-react';
import {
  estimateRecommendedPrintMm,
  HAMMING_MODES,
  verifySdmqrImage,
  type AttackScenario,
  type ExperimentLogEntry,
  type RawImage,
  type VerifyResult,
} from '../sdmqr';

interface VerifyTabProps {
  trustedPublicKeyHex: string;
  setTrustedPublicKeyHex: (v: string) => void;
  defaultPublicKeyHex: string;
  incomingImage: { img: RawImage; label: string; scenario: AttackScenario; seq: number } | null;
  onAddExperimentLog: (entry: ExperimentLogEntry) => void;
}

const MAX_PHOTO_DIM = 3200;

async function blobToRawImage(blob: Blob): Promise<RawImage> {
  const bitmap = await createImageBitmap(blob);
  const longest = Math.max(bitmap.width, bitmap.height);
  const scale = longest > MAX_PHOTO_DIM ? MAX_PHOTO_DIM / longest : 1;
  const w = Math.max(1, Math.round(bitmap.width * scale));
  const h = Math.max(1, Math.round(bitmap.height * scale));
  const canvas = document.createElement('canvas');
  canvas.width = w;
  canvas.height = h;
  const ctx = canvas.getContext('2d');
  if (!ctx) throw new Error('Canvas 2D 컨텍스트 생성 실패');
  ctx.drawImage(bitmap, 0, 0, w, h);
  bitmap.close();
  const imgData = ctx.getImageData(0, 0, w, h);
  return { data: imgData.data, width: w, height: h };
}

export const VerifyTab: React.FC<VerifyTabProps> = ({
  trustedPublicKeyHex,
  setTrustedPublicKeyHex,
  defaultPublicKeyHex,
  incomingImage,
  onAddExperimentLog,
}) => {
  const [cameraActive, setCameraActive] = useState(false);
  const [cameraError, setCameraError] = useState<string | null>(null);
  const [decoding, setDecoding] = useState(false);
  const [sourceType, setSourceType] = useState<'camera' | 'photo' | 'simulation'>('photo');
  const [sourceLabel, setSourceLabel] = useState<string>('');
  const [lastRawImage, setLastRawImage] = useState<RawImage | null>(null);
  const [result, setResult] = useState<VerifyResult | null>(null);
  const [logScenario, setLogScenario] = useState<AttackScenario | 'unknown'>('normal');
  const [logNote, setLogNote] = useState('');
  const [savedFeedback, setSavedFeedback] = useState(false);

  const videoRef = useRef<HTMLVideoElement | null>(null);
  const streamRef = useRef<MediaStream | null>(null);
  const scanTimerRef = useRef<number | null>(null);
  const busyRef = useRef(false);
  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const captureInputRef = useRef<HTMLInputElement | null>(null);

  const origCanvasRef = useRef<HTMLCanvasElement | null>(null);
  const unwarpCanvasRef = useRef<HTMLCanvasElement | null>(null);
  const orientCanvasRef = useRef<HTMLCanvasElement | null>(null);

  const runVerification = useCallback(
    async (
      img: RawImage,
      src: 'camera' | 'photo' | 'simulation',
      label: string,
      stopOnSuccess = false
    ) => {
      if (busyRef.current) return;
      busyRef.current = true;
      setDecoding(true);
      try {
        const res = await verifySdmqrImage(img, trustedPublicKeyHex);
        // For live scanning, don't overwrite a previous good result with empty QR_NOT_FOUND frames
        if (src === 'camera' && res.status === 'QR_NOT_FOUND') {
          return;
        }
        setLastRawImage(img);
        setSourceType(src);
        setSourceLabel(label);
        setResult(res);

        if (stopOnSuccess && res.status !== 'QR_NOT_FOUND') {
          stopCamera();
        }
      } finally {
        busyRef.current = false;
        setDecoding(false);
      }
    },
    [trustedPublicKeyHex]
  );

  const stopCamera = useCallback(() => {
    if (scanTimerRef.current !== null) {
      window.clearInterval(scanTimerRef.current);
      scanTimerRef.current = null;
    }
    if (streamRef.current) {
      streamRef.current.getTracks().forEach((t) => t.stop());
      streamRef.current = null;
    }
    if (videoRef.current) {
      videoRef.current.srcObject = null;
    }
    setCameraActive(false);
  }, []);

  useEffect(() => {
    return () => stopCamera();
  }, [stopCamera]);

  // Handle direct test sent from GenerateTab
  useEffect(() => {
    if (!incomingImage) return;
    setLogScenario(incomingImage.scenario);
    void runVerification(incomingImage.img, 'simulation', `생성 탭 직접 테스트 · ${incomingImage.label}`);
  }, [incomingImage, runVerification]);

  // Clipboard paste (Ctrl+V) support for instant screenshot/photo verification
  useEffect(() => {
    const onPaste = async (e: ClipboardEvent) => {
      const items = e.clipboardData?.items;
      if (!items) return;
      for (const item of items) {
        if (item.type.startsWith('image/')) {
          const file = item.getAsFile();
          if (file) {
            const raw = await blobToRawImage(file);
            await runVerification(raw, 'photo', `클립보드 이미지 (${raw.width}×${raw.height})`);
          }
          break;
        }
      }
    };
    window.addEventListener('paste', onPaste);
    return () => window.removeEventListener('paste', onPaste);
  }, [runVerification]);

  // Draw the 3-stage Computer Vision Preprocessing & Ellipse Demodulation HUD
  useEffect(() => {
    if (!result) return;

    // Stage 1: Original image + detected 4 QR corners
    if (lastRawImage && origCanvasRef.current) {
      const c = origCanvasRef.current;
      const maxW = 480;
      const scale = Math.min(1, maxW / Math.max(lastRawImage.width, lastRawImage.height));
      c.width = Math.max(1, Math.round(lastRawImage.width * scale));
      c.height = Math.max(1, Math.round(lastRawImage.height * scale));
      const ctx = c.getContext('2d');
      if (ctx) {
        const tmp = document.createElement('canvas');
        tmp.width = lastRawImage.width;
        tmp.height = lastRawImage.height;
        const tctx = tmp.getContext('2d');
        if (tctx) {
          tctx.putImageData(
            new ImageData(
              new Uint8ClampedArray(lastRawImage.data),
              lastRawImage.width,
              lastRawImage.height
            ),
            0,
            0
          );
          ctx.drawImage(tmp, 0, 0, c.width, c.height);
        }
        if (result.corners) {
          ctx.strokeStyle = result.ok ? '#10b981' : '#ef4444';
          ctx.lineWidth = 3;
          ctx.beginPath();
          result.corners.forEach((pt, idx) => {
            const x = pt.x * scale;
            const y = pt.y * scale;
            if (idx === 0) ctx.moveTo(x, y);
            else ctx.lineTo(x, y);
          });
          ctx.closePath();
          ctx.stroke();

          result.corners.forEach((pt) => {
            ctx.fillStyle = '#0ea5e9';
            ctx.beginPath();
            ctx.arc(pt.x * scale, pt.y * scale, 5, 0, Math.PI * 2);
            ctx.fill();
          });
        }
      }
    }

    // Stage 2: Perspective-unwarped flat QR image
    if (result.unwarpedImage && unwarpCanvasRef.current) {
      const u = result.unwarpedImage;
      const c = unwarpCanvasRef.current;
      c.width = u.width;
      c.height = u.height;
      const ctx = c.getContext('2d');
      if (ctx) {
        ctx.putImageData(new ImageData(new Uint8ClampedArray(u.data), u.width, u.height), 0, 0);
      }
    }

    // Stage 3: Ellipse orientation demodulation map ('/' blue = 0, '\' orange = 1)
    if (result.orientationSamples && result.gridSize && orientCanvasRef.current) {
      const N = result.gridSize;
      const cell = 10;
      const c = orientCanvasRef.current;
      c.width = N * cell;
      c.height = N * cell;
      const ctx = c.getContext('2d');
      if (ctx) {
        ctx.fillStyle = '#f8fafc';
        ctx.fillRect(0, 0, c.width, c.height);

        // Draw subtle finder boxes for spatial reference
        ctx.fillStyle = '#cbd5e1';
        ctx.fillRect(0, 0, 7 * cell, 7 * cell);
        ctx.fillRect((N - 7) * cell, 0, 7 * cell, 7 * cell);
        ctx.fillRect(0, (N - 7) * cell, 7 * cell, 7 * cell);

        for (const s of result.orientationSamples) {
          const cx = (s.col + 0.5) * cell;
          const cy = (s.row + 0.5) * cell;
          const alpha = Math.max(0.25, Math.min(1, s.confidence * 1.5));
          ctx.strokeStyle =
            s.bit === 0 ? `rgba(29, 78, 216, ${alpha})` : `rgba(234, 88, 12, ${alpha})`;
          ctx.lineWidth = 2.2;
          ctx.beginPath();
          const r = cell * 0.36;
          if (s.bit === 0) {
            // '/'
            ctx.moveTo(cx - r, cy + r);
            ctx.lineTo(cx + r, cy - r);
          } else {
            // '\'
            ctx.moveTo(cx - r, cy - r);
            ctx.lineTo(cx + r, cy + r);
          }
          ctx.stroke();
        }
      }
    }
  }, [result, lastRawImage]);

  const startCamera = async () => {
    setCameraError(null);
    try {
      const stream = await navigator.mediaDevices.getUserMedia({
        video: {
          facingMode: { ideal: 'environment' },
          width: { ideal: 1920 },
          height: { ideal: 1080 },
        },
        audio: false,
      });

      // Request continuous autofocus when supported by Android Chrome
      const track = stream.getVideoTracks()[0];
      if (track && 'applyConstraints' in track) {
        try {
          await track.applyConstraints({
            advanced: [{ focusMode: 'continuous' } as MediaTrackConstraintSet],
          });
        } catch {
          // Ignore unsupported advanced constraints
        }
      }

      streamRef.current = stream;
      if (videoRef.current) {
        videoRef.current.srcObject = stream;
        await videoRef.current.play();
      }
      setCameraActive(true);

      // Periodic live video scan (every 420ms)
      scanTimerRef.current = window.setInterval(() => {
        const video = videoRef.current;
        if (!video || video.readyState < 2 || busyRef.current) return;
        const w = video.videoWidth;
        const h = video.videoHeight;
        if (!w || !h) return;
        const c = document.createElement('canvas');
        c.width = w;
        c.height = h;
        const ctx = c.getContext('2d');
        if (!ctx) return;
        ctx.drawImage(video, 0, 0, w, h);
        const id = ctx.getImageData(0, 0, w, h);
        void runVerification(
          { data: id.data, width: w, height: h },
          'camera',
          `실시간 카메라 (${w}×${h})`,
          true
        );
      }, 420);
    } catch (e) {
      setCameraError(
        `카메라를 열 수 없습니다: ${e instanceof Error ? e.message : String(e)}. 아래 '12MP 사진 촬영' 또는 '사진 업로드'를 이용하세요.`
      );
    }
  };

  /** Captures full-resolution still photo via ImageCapture.takePhoto() when camera is active, or falls back to native phone camera shutter */
  const handleHighResShutter = async () => {
    const track = streamRef.current?.getVideoTracks()[0];
    const ImageCaptureCtor = (window as unknown as {
      ImageCapture?: new (t: MediaStreamTrack) => { takePhoto: () => Promise<Blob> };
    }).ImageCapture;

    if (cameraActive && track && ImageCaptureCtor) {
      try {
        setDecoding(true);
        const cap = new ImageCaptureCtor(track);
        const blob = await cap.takePhoto();
        const raw = await blobToRawImage(blob);
        stopCamera();
        await runVerification(raw, 'photo', `고화질 셔터 촬영 (${raw.width}×${raw.height})`);
        return;
      } catch {
        // Fallback to frame grab below
      } finally {
        setDecoding(false);
      }
    }

    if (cameraActive && videoRef.current && videoRef.current.videoWidth > 0) {
      const v = videoRef.current;
      const c = document.createElement('canvas');
      c.width = v.videoWidth;
      c.height = v.videoHeight;
      const ctx = c.getContext('2d');
      if (ctx) {
        ctx.drawImage(v, 0, 0);
        const id = ctx.getImageData(0, 0, c.width, c.height);
        stopCamera();
        await runVerification(
          { data: id.data, width: c.width, height: c.height },
          'camera',
          `카메라 스냅샷 (${c.width}×${c.height})`
        );
        return;
      }
    }

    // Fallback: native smartphone camera app (full 12MP sensor!)
    captureInputRef.current?.click();
  };

  const handleFileChange = async (e: React.ChangeEvent<HTMLInputElement>, labelPrefix: string) => {
    const file = e.target.files?.[0];
    e.target.value = '';
    if (!file) return;
    try {
      setDecoding(true);
      const raw = await blobToRawImage(file);
      await runVerification(raw, 'photo', `${labelPrefix}: ${file.name} (${raw.width}×${raw.height})`);
    } catch (err) {
      setCameraError(err instanceof Error ? err.message : String(err));
    } finally {
      setDecoding(false);
    }
  };

  const handleSaveLog = () => {
    if (!result || !result.gridSize) return;
    const mode = result.detectedHammingMode ?? 'none';
    onAddExperimentLog({
      id: `${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
      timestamp: new Date().toLocaleTimeString('ko-KR'),
      source: sourceType,
      scenario: logScenario,
      hammingMode: mode,
      qrVersion: result.qrVersion ?? 0,
      gridSize: result.gridSize,
      printMm: estimateRecommendedPrintMm(result.gridSize),
      status: result.status,
      hammingErrorsCorrected: result.hammingErrorsCorrected,
      doubleErrorsDetected: result.doubleErrorsDetected,
      meanConfidence: Math.round(result.meanOrientationConfidence * 1000) / 10,
      decodeMs: Math.round(result.decodeMs),
      note: logNote || sourceLabel,
    });
    setSavedFeedback(true);
    setTimeout(() => setSavedFeedback(false), 1800);
  };

  const renderVerdictIcon = (status: VerifyResult['status']) => {
    switch (status) {
      case 'AUTHENTIC':
        return <ShieldCheck size={28} color="#059669" style={{ flexShrink: 0 }} />;
      case 'SIGNATURE_MISMATCH':
        return <ShieldAlert size={28} color="#dc2626" style={{ flexShrink: 0 }} />;
      case 'UNTRUSTED_KEY':
        return <ShieldOff size={28} color="#7c3aed" style={{ flexShrink: 0 }} />;
      case 'DECODE_ERROR':
        return <AlertTriangle size={28} color="#d97706" style={{ flexShrink: 0 }} />;
      default:
        return <HelpCircle size={28} color="#64748b" style={{ flexShrink: 0 }} />;
    }
  };

  return (
    <div className="two-col">
      {/* Left: Camera & Photo Input */}
      <div className="stack">
        <div className="card stack">
          <div>
            <h2 className="card-title">
              <Camera size={18} color="#1d4ed8" /> 활동 3 · 스마트폰 촬영 및 진위 스캐너
            </h2>
            <p className="card-desc">
              타원의 미세한 기울기를 읽으려면 <strong>12~20 cm 근접 거리</strong>에서 초점을 맞춘 뒤{' '}
              <strong>고화질 사진 셔터</strong>로 찍는 것이 가장 정확합니다.
            </p>
          </div>

          <div className="video-stage">
            <video ref={videoRef} className="video-el" playsInline muted />
            {cameraActive ? (
              <div className="video-overlay-guide">
                <div className="guide-frame" />
              </div>
            ) : (
              <div className="video-placeholder">
                <Camera size={36} opacity={0.6} />
                <div>
                  <strong>실시간 카메라</strong>를 켜거나, 아래 <strong>12MP 사진 촬영 / 업로드</strong>로
                  검증할 QR 사진을 선택하세요.
                </div>
                <div style={{ fontSize: '0.78rem', opacity: 0.75 }}>
                  (PC에서는 스크린샷 복사 후 Ctrl+V 붙여넣기도 바로 작동합니다)
                </div>
              </div>
            )}
          </div>

          {cameraError && (
            <div className="verdict-banner verdict-DECODE_ERROR" style={{ padding: 12 }}>
              <div style={{ fontSize: '0.84rem' }}>{cameraError}</div>
            </div>
          )}

          <div className="btn-row">
            {!cameraActive ? (
              <button type="button" className="btn btn-primary" onClick={startCamera}>
                <Camera size={15} /> 실시간 카메라 켜기
              </button>
            ) : (
              <button type="button" className="btn btn-danger" onClick={stopCamera}>
                <CameraOff size={15} /> 카메라 중지
              </button>
            )}

            <button
              type="button"
              className="btn btn-emerald"
              onClick={handleHighResShutter}
              disabled={decoding}
            >
              <Sparkles size={15} /> {cameraActive ? '초고화질 스틸 셔터' : '12MP 폰 카메라 촬영 (추천)'}
            </button>

            <button
              type="button"
              className="btn"
              onClick={() => fileInputRef.current?.click()}
              disabled={decoding}
            >
              <ImagePlus size={15} /> 사진 파일 업로드
            </button>
          </div>

          {/* Hidden native inputs */}
          <input
            ref={captureInputRef}
            type="file"
            accept="image/*"
            capture="environment"
            style={{ display: 'none' }}
            onChange={(e) => handleFileChange(e, '폰 카메라 촬영')}
          />
          <input
            ref={fileInputRef}
            type="file"
            accept="image/*"
            style={{ display: 'none' }}
            onChange={(e) => handleFileChange(e, '파일 업로드')}
          />
        </div>

        {/* Trusted Public Key Card */}
        <div className="card stack">
          <div className="field">
            <label className="field-label">
              <span style={{ display: 'inline-flex', alignItems: 'center', gap: 5 }}>
                <KeyRound size={14} /> 신뢰하는 공식 기관 공개키 (Ed25519 · 64 Hex)
              </span>
              <button
                type="button"
                className="btn btn-sm"
                onClick={() => setTrustedPublicKeyHex(defaultPublicKeyHex)}
              >
                기본 공식 키 복원
              </button>
            </label>
            <textarea
              className="textarea mono"
              value={trustedPublicKeyHex}
              onChange={(e) => setTrustedPublicKeyHex(e.target.value.trim())}
              style={{ fontSize: '0.78rem', minHeight: 54 }}
            />
          </div>
          {lastRawImage && (
            <button
              type="button"
              className="btn btn-soft btn-sm"
              onClick={() => runVerification(lastRawImage, sourceType, sourceLabel)}
              disabled={decoding}
            >
              현재 공개키로 마지막 사진 다시 검증
            </button>
          )}
        </div>
      </div>

      {/* Right: Verdict, Telemetry, and 3-Stage Computer Vision Pipeline HUD */}
      <div className="stack">
        {!result ? (
          <div className="card" style={{ textAlign: 'center', padding: '44px 24px', color: '#64748b' }}>
            <ShieldCheck size={42} opacity={0.35} style={{ marginBottom: 10 }} />
            <div style={{ fontWeight: 800, color: '#334155', fontSize: '1rem' }}>
              검증 결과가 여기에 표시됩니다
            </div>
            <p style={{ fontSize: '0.86rem', margin: '6px 0 0' }}>
              왼쪽에서 QR을 촬영하거나, <strong>QR 생성 탭 → 즉시 검증 탭으로 테스트</strong> 버튼을 눌러
              전처리·타원 복조·전자서명 검증 전 과정을 확인해보세요.
            </p>
          </div>
        ) : (
          <>
            {/* Verdict Banner */}
            <div className={`verdict-banner verdict-${result.status}`}>
              {renderVerdictIcon(result.status)}
              <div style={{ flex: 1, minWidth: 0 }}>
                <h3 className="verdict-title">{result.summary}</h3>
                <p className="verdict-detail">{result.detail}</p>
                {result.decodedUrl && (
                  <div className="verdict-url mono">
                    <strong>QR 원문 URL:</strong> {result.decodedUrl}{' '}
                    {result.ok && /^https?:\/\//i.test(result.decodedUrl) && (
                      <a
                        href={result.decodedUrl}
                        target="_blank"
                        rel="noreferrer"
                        style={{
                          marginLeft: 6,
                          color: '#059669',
                          fontWeight: 700,
                          textDecoration: 'underline',
                          display: 'inline-flex',
                          alignItems: 'center',
                          gap: 3,
                        }}
                      >
                        안전 접속 <ExternalLink size={12} />
                      </a>
                    )}
                  </div>
                )}
              </div>
            </div>

            {/* Technical Metrics */}
            <div className="card stack">
              <div className="card-header" style={{ marginBottom: 0 }}>
                <h3 className="card-title">해밍 오류정정 & 전자서명 판독 리포트</h3>
                <span className="pill pill-slate mono">{Math.round(result.decodeMs)} ms</span>
              </div>

              <div className="metrics-grid">
                <div className="metric-box">
                  <div className="metric-label">감지된 해밍코드</div>
                  <div className="metric-val mono" style={{ fontSize: '0.9rem' }}>
                    {result.detectedHammingMode
                      ? HAMMING_MODES[result.detectedHammingMode].shortLabel
                      : '미검출'}
                  </div>
                </div>
                <div className="metric-box">
                  <div className="metric-label">해밍 정정 오류</div>
                  <div className="metric-val mono">
                    {result.hammingErrorsCorrected} bit
                    {result.doubleErrorsDetected > 0 && (
                      <span style={{ color: '#dc2626', fontSize: '0.75rem' }}>
                        {' '}
                        (DED {result.doubleErrorsDetected})
                      </span>
                    )}
                  </div>
                </div>
                <div className="metric-box">
                  <div className="metric-label">타원 기울기 신뢰도</div>
                  <div className="metric-val mono">
                    {(result.meanOrientationConfidence * 100).toFixed(1)}%
                  </div>
                </div>
                <div className="metric-box">
                  <div className="metric-label">KeyID 일치</div>
                  <div className="metric-val mono" style={{ fontSize: '0.9rem' }}>
                    {result.detectedKeyId !== undefined
                      ? `0x${result.detectedKeyId.toString(16).padStart(2, '0').toUpperCase()} `
                      : '- '}
                    {result.detectedKeyId !== undefined &&
                      (result.keyIdMatched ? '✓' : '✗ 불일치')}
                  </div>
                </div>
              </div>

              <div style={{ fontSize: '0.78rem', color: '#475569' }}>
                소스: <strong>{sourceLabel}</strong> · QR v{result.qrVersion ?? '-'} (
                {result.gridSize ? `${result.gridSize}×${result.gridSize}` : '-'}) · 정밀 격자 동기화:{' '}
                <strong>{result.usedExactMatrixSync ? '정확 일치 (Zero Bit-Slip)' : '적응 이진화 폴백'}</strong>
              </div>

              {/* Save to Experiment Log */}
              {result.gridSize && (
                <div
                  style={{
                    borderTop: '1px solid #e2e8f0',
                    paddingTop: 12,
                    display: 'flex',
                    flexWrap: 'wrap',
                    gap: 8,
                    alignItems: 'center',
                  }}
                >
                  <select
                    className="select"
                    style={{ width: 'auto', padding: '7px 10px', fontSize: '0.82rem' }}
                    value={logScenario}
                    onChange={(e) => setLogScenario(e.target.value as AttackScenario | 'unknown')}
                  >
                    <option value="normal">① 정상 QR</option>
                    <option value="tampered_url">② 주소 변조 QR</option>
                    <option value="corrupted_sig">③ 서명 위조 QR</option>
                    <option value="wrong_key">④ 다른 키 QR</option>
                    <option value="unknown">기타 / 일반 QR</option>
                  </select>
                  <input
                    className="input"
                    style={{ flex: 1, minWidth: 140, padding: '7px 10px', fontSize: '0.82rem' }}
                    value={logNote}
                    onChange={(e) => setLogNote(e.target.value)}
                    placeholder="메모 (예: 거리 15cm, A4 인쇄물)"
                  />
                  <button type="button" className="btn btn-primary btn-sm" onClick={handleSaveLog}>
                    {savedFeedback ? <ClipboardCheck size={14} /> : <PlusCircle size={14} />}
                    {savedFeedback ? '기록표에 저장됨!' : '실험 기록표에 저장'}
                  </button>
                </div>
              )}
            </div>

            {/* 3-Stage Computer Vision Pipeline Visualization HUD */}
            {result.unwarpedImage && (
              <div className="card stack">
                <div>
                  <h3 className="card-title">
                    <CheckCircle2 size={17} color="#1d4ed8" /> 영상 전처리 → 투시 보정 → 타원 방향 복조 과정
                  </h3>
                  <p className="card-desc">
                    보고서에 그대로 첨부할 수 있는 단계별 시각 확인 창입니다.
                  </p>
                </div>

                <div className="pipeline-grid">
                  <div className="pipeline-step">
                    <span className="pipeline-step-title">① 입력 사진 + 4 기준점 검출</span>
                    <canvas ref={origCanvasRef} className="pipeline-canvas" />
                  </div>
                  <div className="pipeline-step">
                    <span className="pipeline-step-title">② 호모그래피 투시 보정 (정면화)</span>
                    <canvas ref={unwarpCanvasRef} className="pipeline-canvas" />
                  </div>
                  <div className="pipeline-step">
                    <span className="pipeline-step-title">③ 2차 모멘트 타원 방향 맵 (/ · \)</span>
                    <canvas ref={orientCanvasRef} className="pipeline-canvas" />
                  </div>
                </div>
              </div>
            )}
          </>
        )}
      </div>
    </div>
  );
};
