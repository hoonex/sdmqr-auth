import React, { useCallback, useEffect, useRef, useState } from 'react';
import {
  estimateRecommendedPrintMm,
  HAMMING_MODES,
  verifySdmqrImage,
  type AttackScenario,
  type ExperimentLogEntry,
  type RawImage,
  type VerifyResult,
  type VerifyStatus,
} from '../sdmqr';

export interface PersistedVerifyState {
  sourceType: 'camera' | 'photo' | 'simulation';
  sourceLabel: string;
  lastRawImage: RawImage | null;
  result: VerifyResult | null;
  logScenario: AttackScenario | 'unknown';
}

interface VerifyTabProps {
  trustedPublicKeyHex: string;
  setTrustedPublicKeyHex: (v: string) => void;
  defaultPublicKeyHex: string;
  incomingImage: {
    img: RawImage;
    label: string;
    scenario: AttackScenario | 'unknown';
    seq: number;
  } | null;
  onConsumeIncoming: () => void;
  verifyState: PersistedVerifyState;
  onUpdateVerify: (next: Partial<PersistedVerifyState>) => void;
  onAddExperimentLog: (entry: ExperimentLogEntry) => void;
}

const MAX_PHOTO_DIM = 3200;

/** Decodes any JPEG/PNG/HEIC/WebP blob honoring EXIF rotation, with safe <img> fallback for iOS/Android Safari */
async function blobToRawImage(blob: Blob): Promise<RawImage> {
  const drawScaled = (src: CanvasImageSource, origW: number, origH: number): RawImage => {
    const longest = Math.max(origW, origH);
    const scale = longest > MAX_PHOTO_DIM ? MAX_PHOTO_DIM / longest : 1;
    const w = Math.max(1, Math.round(origW * scale));
    const h = Math.max(1, Math.round(origH * scale));
    const canvas = document.createElement('canvas');
    canvas.width = w;
    canvas.height = h;
    const ctx = canvas.getContext('2d');
    if (!ctx) throw new Error('Canvas 2D 컨텍스트 생성 실패');
    ctx.drawImage(src, 0, 0, w, h);
    const imgData = ctx.getImageData(0, 0, w, h);
    return { data: imgData.data, width: w, height: h };
  };

  if (typeof createImageBitmap === 'function') {
    try {
      const bitmap = await createImageBitmap(blob, { imageOrientation: 'from-image' });
      try {
        return drawScaled(bitmap, bitmap.width, bitmap.height);
      } finally {
        bitmap.close();
      }
    } catch {
      // Fall through to HTMLImageElement loader
    }
  }

  return await new Promise<RawImage>((resolve, reject) => {
    const url = URL.createObjectURL(blob);
    const img = new Image();
    img.onload = () => {
      try {
        resolve(drawScaled(img, img.naturalWidth || img.width, img.naturalHeight || img.height));
      } catch (e) {
        reject(e);
      } finally {
        URL.revokeObjectURL(url);
      }
    };
    img.onerror = () => {
      URL.revokeObjectURL(url);
      reject(new Error('이미지 파일을 읽을 수 없습니다.'));
    };
    img.src = url;
  });
}

const STATUS_KICKER: Record<VerifyStatus, string> = {
  AUTHENTIC: 'AUTHENTIC · 정품 확인',
  SIGNATURE_MISMATCH: 'QSHING ALERT · 서명 불일치',
  UNTRUSTED_KEY: 'UNTRUSTED KEY · 미등록 키',
  DECODE_ERROR: 'DECODE ERROR · 손상 검출',
  NO_SECONDARY_CHANNEL: 'STANDARD QR · 보조 채널 없음',
  QR_NOT_FOUND: 'NOT FOUND · 인식 실패',
};

export const VerifyTab: React.FC<VerifyTabProps> = ({
  trustedPublicKeyHex,
  setTrustedPublicKeyHex,
  defaultPublicKeyHex,
  incomingImage,
  onConsumeIncoming,
  verifyState,
  onUpdateVerify,
  onAddExperimentLog,
}) => {
  const { sourceType, sourceLabel, lastRawImage, result, logScenario } = verifyState;

  const [cameraActive, setCameraActive] = useState(false);
  const [cameraError, setCameraError] = useState<string | null>(null);
  const [liveHint, setLiveHint] = useState<string>('QR을 사각형 안에 맞추세요');
  const [decoding, setDecoding] = useState(false);
  const [logNote, setLogNote] = useState('');
  const [savedFeedback, setSavedFeedback] = useState(false);

  const videoRef = useRef<HTMLVideoElement | null>(null);
  const streamRef = useRef<MediaStream | null>(null);
  const scanTimerRef = useRef<number | null>(null);
  const frameBusyRef = useRef(false);
  const epochRef = useRef(0);
  const trustedKeyRef = useRef(trustedPublicKeyHex);
  const stableFailureRef = useRef<{ status: VerifyStatus | null; count: number }>({
    status: null,
    count: 0,
  });

  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const captureInputRef = useRef<HTMLInputElement | null>(null);

  const origCanvasRef = useRef<HTMLCanvasElement | null>(null);
  const unwarpCanvasRef = useRef<HTMLCanvasElement | null>(null);
  const orientCanvasRef = useRef<HTMLCanvasElement | null>(null);

  useEffect(() => {
    trustedKeyRef.current = trustedPublicKeyHex;
  }, [trustedPublicKeyHex]);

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
    stableFailureRef.current = { status: null, count: 0 };
    frameBusyRef.current = false;
    setCameraActive(false);
  }, []);

  useEffect(() => {
    return () => stopCamera();
  }, [stopCamera]);

  /** Runs a manual / deliberate verification (shutter, upload, paste, or direct test) — never dropped by live frames! */
  const runManualVerification = useCallback(
    async (
      img: RawImage,
      src: 'camera' | 'photo' | 'simulation',
      label: string,
      scenarioOverride?: AttackScenario | 'unknown'
    ) => {
      stopCamera();
      const myEpoch = ++epochRef.current;
      setCameraError(null);
      setDecoding(true);
      try {
        const res = await verifySdmqrImage(img, trustedKeyRef.current);
        if (epochRef.current !== myEpoch) return;
        onUpdateVerify({
          lastRawImage: img,
          sourceType: src,
          sourceLabel: label,
          result: res,
          ...(scenarioOverride ? { logScenario: scenarioOverride } : {}),
        });
      } catch (e) {
        if (epochRef.current === myEpoch) {
          setCameraError(e instanceof Error ? e.message : String(e));
        }
      } finally {
        if (epochRef.current === myEpoch) {
          setDecoding(false);
        }
      }
    },
    [onUpdateVerify, stopCamera]
  );

  // Consume incoming direct test from GenerateTab exactly once
  useEffect(() => {
    if (!incomingImage) return;
    const { img, label, scenario } = incomingImage;
    onConsumeIncoming();
    void runManualVerification(img, 'simulation', `생성 탭 직접 테스트 · ${label}`, scenario);
  }, [incomingImage, onConsumeIncoming, runManualVerification]);

  // Clipboard paste (Ctrl+V)
  useEffect(() => {
    const onPaste = async (e: ClipboardEvent) => {
      const items = e.clipboardData?.items;
      if (!items) return;
      for (const item of items) {
        if (item.type.startsWith('image/')) {
          const file = item.getAsFile();
          if (file) {
            try {
              const raw = await blobToRawImage(file);
              await runManualVerification(raw, 'photo', `클립보드 (${raw.width}×${raw.height})`);
            } catch (err) {
              setCameraError(err instanceof Error ? err.message : String(err));
            }
          }
          break;
        }
      }
    };
    window.addEventListener('paste', onPaste);
    return () => window.removeEventListener('paste', onPaste);
  }, [runManualVerification]);

  // Draw the 3-stage Computer Vision pipeline canvases whenever result or image updates (including after tab revisit!)
  useEffect(() => {
    if (!result) return;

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
          ctx.strokeStyle = result.ok ? '#0c6b3f' : '#b42318';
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
            ctx.fillStyle = '#2563eb';
            ctx.beginPath();
            ctx.arc(pt.x * scale, pt.y * scale, 4.5, 0, Math.PI * 2);
            ctx.fill();
          });
        }
      }
    }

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

    if (result.orientationSamples && result.gridSize && orientCanvasRef.current) {
      const N = result.gridSize;
      const cell = 10;
      const c = orientCanvasRef.current;
      c.width = N * cell;
      c.height = N * cell;
      const ctx = c.getContext('2d');
      if (ctx) {
        ctx.fillStyle = '#ffffff';
        ctx.fillRect(0, 0, c.width, c.height);

        ctx.fillStyle = '#dfe3ea';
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
            ctx.moveTo(cx - r, cy + r);
            ctx.lineTo(cx + r, cy - r);
          } else {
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
    setLiveHint('카메라 초기화 중...');
    stableFailureRef.current = { status: null, count: 0 };
    const sessionEpoch = ++epochRef.current;

    try {
      if (!navigator.mediaDevices?.getUserMedia) {
        throw new Error('이 브라우저는 실시간 카메라 API를 지원하지 않습니다.');
      }

      const stream = await navigator.mediaDevices.getUserMedia({
        video: {
          facingMode: { ideal: 'environment' },
          width: { ideal: 1920 },
          height: { ideal: 1080 },
        },
        audio: false,
      });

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
      setLiveHint('QR을 사각형 안에 맞추고 잠시 고정하세요');

      scanTimerRef.current = window.setInterval(async () => {
        const video = videoRef.current;
        if (!video || video.readyState < 2 || frameBusyRef.current) return;
        const w = video.videoWidth;
        const h = video.videoHeight;
        if (!w || !h) return;

        frameBusyRef.current = true;
        try {
          const c = document.createElement('canvas');
          c.width = w;
          c.height = h;
          const ctx = c.getContext('2d');
          if (!ctx) return;
          ctx.drawImage(video, 0, 0, w, h);
          const id = ctx.getImageData(0, 0, w, h);
          const raw: RawImage = { data: id.data, width: w, height: h };

          const res = await verifySdmqrImage(raw, trustedKeyRef.current);
          if (epochRef.current !== sessionEpoch) return;

          if (res.status === 'QR_NOT_FOUND') {
            stableFailureRef.current = { status: null, count: 0 };
            setLiveHint('QR 찾는 중 · 12~20 cm 거리 권장');
            return;
          }

          // Authentic locks immediately!
          if (res.status === 'AUTHENTIC') {
            stopCamera();
            onUpdateVerify({
              lastRawImage: raw,
              sourceType: 'camera',
              sourceLabel: `실시간 카메라 (${w}×${h})`,
              result: res,
            });
            return;
          }

          // For non-authentic outcomes (e.g. blurry autofocus transition), require 3 consistent frames
          // before stopping so unfocused frames never falsely declare a real SDMQR as plain QR!
          const confPct = Math.round(res.meanOrientationConfidence * 100);
          if (stableFailureRef.current.status === res.status) {
            stableFailureRef.current.count += 1;
          } else {
            stableFailureRef.current = { status: res.status, count: 1 };
          }

          const cnt = stableFailureRef.current.count;
          setLiveHint(`초점·서명 확인 중 (${cnt}/3) · 타원 신뢰도 ${confPct}%`);

          if (cnt >= 3) {
            stopCamera();
            onUpdateVerify({
              lastRawImage: raw,
              sourceType: 'camera',
              sourceLabel: `실시간 카메라 (${w}×${h})`,
              result: res,
            });
          }
        } finally {
          frameBusyRef.current = false;
        }
      }, 450);
    } catch (e) {
      setCameraError(
        `${e instanceof Error ? e.message : String(e)} — 아래 '12MP 사진 촬영' 또는 '사진 업로드'를 이용하세요.`
      );
    }
  };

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
        await runManualVerification(raw, 'photo', `고화질 셔터 (${raw.width}×${raw.height})`);
        return;
      } catch {
        // Fallback to frame capture below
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
        await runManualVerification(
          { data: id.data, width: c.width, height: c.height },
          'camera',
          `카메라 스냅샷 (${c.width}×${c.height})`
        );
        return;
      }
    }

    captureInputRef.current?.click();
  };

  const handleFileChange = async (e: React.ChangeEvent<HTMLInputElement>, labelPrefix: string) => {
    const file = e.target.files?.[0];
    e.target.value = '';
    if (!file) return;
    try {
      setDecoding(true);
      const raw = await blobToRawImage(file);
      await runManualVerification(raw, 'photo', `${labelPrefix} (${raw.width}×${raw.height})`);
    } catch (err) {
      setCameraError(err instanceof Error ? err.message : String(err));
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
    setTimeout(() => setSavedFeedback(false), 1600);
  };

  return (
    <div className="split">
      {/* Left: Camera & Photo Input */}
      <div className="stack">
        <section className="surface stack">
          <div>
            <h2 className="section-title">카메라 · 사진 검증</h2>
            <p className="section-sub">
              12~20 cm 근접 거리에서 초점을 맞춘 뒤 고화질 사진 촬영을 권장합니다.
            </p>
          </div>

          <div className="camera-box">
            <video ref={videoRef} className="camera-video" autoPlay playsInline muted />
            {cameraActive ? (
              <>
                <div className="camera-guide">
                  <div className="camera-reticle" />
                </div>
                <div className="camera-hud">{liveHint}</div>
              </>
            ) : (
              <div className="camera-idle">
                <strong>촬영 또는 이미지 선택</strong>
                <span>실시간 카메라를 켜거나 12MP 사진 촬영 · 파일 업로드 · Ctrl+V 붙여넣기</span>
              </div>
            )}
          </div>

          {cameraError && (
            <div className="verdict verdict-DECODE_ERROR" style={{ padding: 14 }}>
              <p className="verdict-desc">{cameraError}</p>
            </div>
          )}

          <div className="actions">
            {!cameraActive ? (
              <button type="button" className="btn btn-dark" onClick={startCamera}>
                실시간 카메라
              </button>
            ) : (
              <button type="button" className="btn btn-danger" onClick={stopCamera}>
                카메라 중지
              </button>
            )}

            <button
              type="button"
              className="btn btn-blue"
              onClick={handleHighResShutter}
              disabled={decoding}
            >
              {decoding ? '분석 중...' : cameraActive ? '지금 고화질 셔터' : '12MP 사진 촬영'}
            </button>

            <button
              type="button"
              className="btn"
              onClick={() => fileInputRef.current?.click()}
              disabled={decoding}
            >
              파일 업로드
            </button>
          </div>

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
        </section>

        <section className="surface stack-sm">
          <div className="field">
            <div className="field-head">
              <span>신뢰 공개키 (Ed25519 · 64 Hex)</span>
              <button
                type="button"
                className="btn btn-sm"
                onClick={() => setTrustedPublicKeyHex(defaultPublicKeyHex)}
              >
                기본 키 복원
              </button>
            </div>
            <textarea
              className="textarea mono"
              value={trustedPublicKeyHex}
              onChange={(e) => setTrustedPublicKeyHex(e.target.value.trim())}
              style={{ fontSize: '0.76rem' }}
            />
          </div>
          {lastRawImage && (
            <div className="actions">
              <button
                type="button"
                className="btn btn-sm"
                onClick={() => runManualVerification(lastRawImage, sourceType, sourceLabel)}
                disabled={decoding}
              >
                현재 공개키로 다시 검증
              </button>
            </div>
          )}
        </section>
      </div>

      {/* Right: Verdict & 3-Stage Pipeline */}
      <div className="stack">
        {!result ? (
          <div className="empty-state">
            <strong>대기 중</strong>
            QR을 촬영하거나 생성 탭에서 ‘바로 검증하기’를 누르면 전처리·타원 복조·서명 결과가 표시됩니다.
          </div>
        ) : (
          <>
            <section className={`verdict verdict-${result.status}`}>
              <span className="verdict-kicker mono">{STATUS_KICKER[result.status]}</span>
              <h3 className="verdict-title">{result.summary}</h3>
              <p className="verdict-desc">{result.detail}</p>
              {result.decodedUrl && (
                <div className="verdict-url mono">
                  <span>{result.decodedUrl}</span>
                  {result.ok && /^https?:\/\//i.test(result.decodedUrl) && (
                    <a
                      href={result.decodedUrl}
                      target="_blank"
                      rel="noreferrer"
                      className="verdict-link"
                    >
                      열기
                    </a>
                  )}
                </div>
              )}
            </section>

            <section className="surface stack">
              <div className="section-head">
                <h3 className="section-title">판독 리포트</h3>
                <span className="tag tag-neutral mono">{Math.round(result.decodeMs)} ms</span>
              </div>

              <div className="metrics">
                <div className="metric">
                  <div className="metric-k">해밍코드</div>
                  <div className="metric-v mono">
                    {result.detectedHammingMode
                      ? HAMMING_MODES[result.detectedHammingMode].shortLabel
                      : '없음'}
                  </div>
                </div>
                <div className="metric">
                  <div className="metric-k">정정 오류</div>
                  <div className="metric-v mono">
                    {result.hammingErrorsCorrected}b
                    {result.doubleErrorsDetected > 0 ? ` · DED ${result.doubleErrorsDetected}` : ''}
                  </div>
                </div>
                <div className="metric">
                  <div className="metric-k">타원 신뢰도</div>
                  <div className="metric-v mono">
                    {(result.meanOrientationConfidence * 100).toFixed(1)}%
                  </div>
                </div>
                <div className="metric">
                  <div className="metric-k">KeyID</div>
                  <div className="metric-v mono">
                    {result.detectedKeyId !== undefined
                      ? `0x${result.detectedKeyId.toString(16).padStart(2, '0').toUpperCase()} ${
                          result.keyIdMatched ? '일치' : '불일치'
                        }`
                      : '-'}
                  </div>
                </div>
              </div>

              <div className="note-bar">
                {sourceLabel} · QR v{result.qrVersion ?? '-'} (
                {result.gridSize ? `${result.gridSize}×${result.gridSize}` : '-'}) ·{' '}
                {result.usedExactMatrixSync ? '정밀 격자 동기화' : '적응 이진화'}
              </div>

              {result.gridSize && (
                <div className="actions">
                  <select
                    className="select"
                    style={{ width: 'auto', padding: '7px 10px', fontSize: '0.82rem' }}
                    value={logScenario}
                    onChange={(e) =>
                      onUpdateVerify({ logScenario: e.target.value as AttackScenario | 'unknown' })
                    }
                  >
                    <option value="normal">정상 QR</option>
                    <option value="tampered_url">주소 변조</option>
                    <option value="corrupted_sig">서명 위조</option>
                    <option value="wrong_key">다른 키</option>
                    <option value="unknown">일반 QR / 기타</option>
                  </select>
                  <input
                    className="input"
                    style={{ flex: 1, minWidth: 130, padding: '7px 10px', fontSize: '0.82rem' }}
                    value={logNote}
                    onChange={(e) => setLogNote(e.target.value)}
                    placeholder="메모 (예: 15cm, A4 인쇄)"
                  />
                  <button type="button" className="btn btn-dark btn-sm" onClick={handleSaveLog}>
                    {savedFeedback ? '저장됨' : '기록 추가'}
                  </button>
                </div>
              )}
            </section>

            {result.unwarpedImage && (
              <section className="surface stack">
                <div>
                  <h3 className="section-title">전처리 · 투시 보정 · 타원 방향 맵</h3>
                  <p className="section-sub">파랑 0(/) · 주황 1(\) · 진할수록 기울기 신뢰도가 높습니다.</p>
                </div>
                <div className="pipe-grid">
                  <div className="pipe-item">
                    <span className="pipe-label">1. 검출 4기준점</span>
                    <canvas ref={origCanvasRef} className="pipe-canvas" />
                  </div>
                  <div className="pipe-item">
                    <span className="pipe-label">2. 호모그래피 정면화</span>
                    <canvas ref={unwarpCanvasRef} className="pipe-canvas" />
                  </div>
                  <div className="pipe-item">
                    <span className="pipe-label">3. 2차 모멘트 복조</span>
                    <canvas ref={orientCanvasRef} className="pipe-canvas" />
                  </div>
                </div>
              </section>
            )}
          </>
        )}
      </div>
    </div>
  );
};
