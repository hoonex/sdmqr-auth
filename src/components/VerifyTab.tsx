import React, { useCallback, useEffect, useRef, useState } from 'react';
import {
  compareVerifyResultWithGroundTruth,
  evaluateAllHammingModesOnMeasuredErrors,
  HAMMING_MODE_LIST,
  HAMMING_MODES,
  verifySdmqrImage,
  type AttackScenario,
  type ExperimentLogEntry,
  type GroundTruthComparison,
  type HammingMode,
  type KeyPairInfo,
  type RawImage,
  type SinglePhotoHammingReplayRow,
  type VerifyResult,
  type VerifyStatus,
} from '../sdmqr';

export interface PersistedVerifyState {
  sourceType: 'camera' | 'photo' | 'simulation';
  sourceLabel: string;
  lastRawImage: RawImage | null;
  result: VerifyResult | null;
  groundTruth: GroundTruthComparison | null;
  replayRows: SinglePhotoHammingReplayRow[] | null;
  logScenario: AttackScenario | 'unknown';
}

interface VerifyTabProps {
  officialKey: KeyPairInfo;
  trustedPublicKeyHex: string;
  setTrustedPublicKeyHex: (v: string) => void;
  defaultPublicKeyHex: string;
  authenticUrl: string;
  defaultHammingMode: HammingMode;
  defaultInterleave: boolean;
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
  AUTHENTIC: 'AUTHENTIC · 서명 일치',
  SIGNATURE_MISMATCH: 'VERIFY FAILED · 가짜이거나 판독 오류',
  UNTRUSTED_KEY: 'UNTRUSTED KEY · 다른 키 또는 프리픽스 오류',
  DECODE_ERROR: 'DECODE ERROR · 보조 채널 판독 실패',
  NO_SECONDARY_CHANNEL: 'NO CHANNEL · 일반 QR 또는 초점 부족',
  QR_NOT_FOUND: 'NOT FOUND · QR 미검출',
};

export const VerifyTab: React.FC<VerifyTabProps> = ({
  officialKey,
  trustedPublicKeyHex,
  setTrustedPublicKeyHex,
  defaultPublicKeyHex,
  authenticUrl,
  defaultHammingMode,
  defaultInterleave,
  incomingImage,
  onConsumeIncoming,
  verifyState,
  onUpdateVerify,
  onAddExperimentLog,
}) => {
  const { sourceType, sourceLabel, lastRawImage, result, groundTruth, replayRows, logScenario } =
    verifyState;

  const [cameraActive, setCameraActive] = useState(false);
  const [cameraError, setCameraError] = useState<string | null>(null);
  const [liveHint, setLiveHint] = useState<string>('QR을 사각형 안에 맞추세요');
  const [decoding, setDecoding] = useState(false);

  // Manual ground-truth comparison override (works even when a blurry photo failed prefix decoding!)
  const [gtModeOverride, setGtModeOverride] = useState<HammingMode>(defaultHammingMode);
  const [gtInterleaveOverride, setGtInterleaveOverride] = useState<boolean>(defaultInterleave);
  const [runningReplay, setRunningReplay] = useState(false);

  // Manual real-world measurement fields for ExperimentLogEntry
  const [actualPrintMm, setActualPrintMm] = useState('');
  const [captureDistanceCm, setCaptureDistanceCm] = useState('');
  const [nativeQrCameraResult, setNativeQrCameraResult] = useState<'untested' | 'ok' | 'fail'>(
    'untested'
  );
  const [logNote, setLogNote] = useState('');
  const [savedFeedback, setSavedFeedback] = useState(false);

  const videoRef = useRef<HTMLVideoElement | null>(null);
  const streamRef = useRef<MediaStream | null>(null);
  const scanTimerRef = useRef<number | null>(null);
  const frameBusyRef = useRef(false);
  const epochRef = useRef(0);
  const trustedKeyRef = useRef(trustedPublicKeyHex);
  const officialPrivRef = useRef(officialKey.privateKeyHex);
  const stableFailureRef = useRef<{ status: VerifyStatus | null; count: number }>({
    status: null,
    count: 0,
  });

  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const captureInputRef = useRef<HTMLInputElement | null>(null);

  const origCanvasRef = useRef<HTMLCanvasElement | null>(null);
  const unwarpCanvasRef = useRef<HTMLCanvasElement | null>(null);
  const orientCanvasRef = useRef<HTMLCanvasElement | null>(null);

  const resetMeasurementForm = () => {
    setActualPrintMm('');
    setCaptureDistanceCm('');
    setNativeQrCameraResult('untested');
    setLogNote('');
    setSavedFeedback(false);
  };

  useEffect(() => {
    trustedKeyRef.current = trustedPublicKeyHex;
  }, [trustedPublicKeyHex]);

  useEffect(() => {
    officialPrivRef.current = officialKey.privateKeyHex;
  }, [officialKey.privateKeyHex]);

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

  /** Automatically computes true raw bit errors when the decoded QR matches our known official key & URL */
  const computeAutoGroundTruth = useCallback(
    async (res: VerifyResult): Promise<GroundTruthComparison | null> => {
      if (!res.rawBits || !res.detectedHammingMode || !res.decodedUrl) return null;
      if (trustedKeyRef.current.toLowerCase() !== officialKey.publicKeyHex.toLowerCase()) {
        return null;
      }
      if (res.decodedUrl.trim() !== authenticUrl.trim()) return null;
      return await compareVerifyResultWithGroundTruth(res, officialPrivRef.current);
    },
    [authenticUrl, officialKey.publicKeyHex]
  );

  const runManualVerification = useCallback(
    async (
      img: RawImage,
      src: 'camera' | 'photo' | 'simulation',
      label: string,
      scenarioOverride?: AttackScenario | 'unknown'
    ) => {
      stopCamera();
      const myEpoch = ++epochRef.current;
      resetMeasurementForm();
      onUpdateVerify({
        result: null,
        groundTruth: null,
        replayRows: null,
        logScenario: scenarioOverride ?? 'unknown',
      });
      setCameraError(null);
      setDecoding(true);
      try {
        const res = await verifySdmqrImage(img, trustedKeyRef.current);
        if (epochRef.current !== myEpoch) return;

        // Only auto-compute ground truth for authentic/normal comparison (never mislabel forged/wrong-key attacks as bit errors)
        const autoGt =
          scenarioOverride && scenarioOverride !== 'normal'
            ? null
            : await computeAutoGroundTruth(res);

        if (epochRef.current !== myEpoch) return;
        if (res.detectedHammingMode) {
          setGtModeOverride(res.detectedHammingMode);
          setGtInterleaveOverride(res.detectedInterleave ?? true);
        }

        onUpdateVerify({
          lastRawImage: img,
          sourceType: src,
          sourceLabel: label,
          result: res,
          groundTruth: autoGt,
          replayRows: null,
          logScenario: scenarioOverride ?? 'unknown',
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
    [computeAutoGroundTruth, onUpdateVerify, stopCamera]
  );

  useEffect(() => {
    if (!incomingImage) return;
    const { img, label, scenario } = incomingImage;
    onConsumeIncoming();
    void runManualVerification(img, 'simulation', `생성 탭 직접 테스트 · ${label}`, scenario);
  }, [incomingImage, onConsumeIncoming, runManualVerification]);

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
    resetMeasurementForm();
    onUpdateVerify({ result: null, groundTruth: null, replayRows: null, logScenario: 'unknown' });
    setCameraError(null);
    setLiveHint('카메라 초기화 중...');
    stableFailureRef.current = { status: null, count: 0 };
    const sessionEpoch = ++epochRef.current;
    let pendingStream: MediaStream | null = null;

    try {
      stopCamera();
      if (!navigator.mediaDevices?.getUserMedia) {
        throw new Error('이 브라우저는 실시간 카메라 API를 지원하지 않습니다.');
      }

      pendingStream = await navigator.mediaDevices.getUserMedia({
        video: {
          facingMode: { ideal: 'environment' },
          width: { ideal: 1920 },
          height: { ideal: 1080 },
        },
        audio: false,
      });

      const track = pendingStream.getVideoTracks()[0];
      if (track && 'applyConstraints' in track) {
        try {
          await track.applyConstraints({
            advanced: [{ focusMode: 'continuous' } as MediaTrackConstraintSet],
          });
        } catch {
          // Ignore unsupported advanced constraints
        }
      }

      streamRef.current = pendingStream;
      if (videoRef.current) {
        videoRef.current.srcObject = pendingStream;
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
            setLiveHint('QR 찾는 중 · 초점을 맞춰주세요');
            return;
          }

          if (res.status === 'AUTHENTIC') {
            stopCamera();
            const gt = await computeAutoGroundTruth(res);
            onUpdateVerify({
              lastRawImage: raw,
              sourceType: 'camera',
              sourceLabel: `실시간 카메라 (${w}×${h})`,
              result: res,
              groundTruth: gt,
              replayRows: null,
            });
            return;
          }

          const confPct = Math.round(res.meanOrientationConfidence * 100);
          if (stableFailureRef.current.status === res.status) {
            stableFailureRef.current.count += 1;
          } else {
            stableFailureRef.current = { status: res.status, count: 1 };
          }

          const cnt = stableFailureRef.current.count;
          setLiveHint(`초점·서명 확인 중 (${cnt}/3) · 기울기 신호 ${confPct}%`);

          if (cnt >= 3) {
            stopCamera();
            const gt = await computeAutoGroundTruth(res);
            onUpdateVerify({
              lastRawImage: raw,
              sourceType: 'camera',
              sourceLabel: `실시간 카메라 (${w}×${h})`,
              result: res,
              groundTruth: gt,
              replayRows: null,
            });
          }
        } catch (e) {
          if (epochRef.current === sessionEpoch) {
            setLiveHint(`프레임 분석 실패 · ${e instanceof Error ? e.message : '다시 시도하세요'}`);
          }
        } finally {
          frameBusyRef.current = false;
        }
      }, 450);
    } catch (e) {
      pendingStream?.getTracks().forEach((t) => t.stop());
      if (streamRef.current === pendingStream) stopCamera();
      setCameraError(
        `${e instanceof Error ? e.message : String(e)} — 아래 '고화질 사진 촬영' 또는 '파일 업로드'를 이용하세요.`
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

  const handleManualGroundTruthCompare = async () => {
    if (!result || !result.rawBits) return;
    try {
      const gt = await compareVerifyResultWithGroundTruth(result, officialKey.privateKeyHex, {
        url: (result.decodedUrl || authenticUrl).trim(),
        hammingMode: gtModeOverride,
        interleave: gtInterleaveOverride,
      });
      onUpdateVerify({ groundTruth: gt, replayRows: null });
    } catch (e) {
      setCameraError(e instanceof Error ? e.message : String(e));
    }
  };

  const handleSinglePhotoReplay = async () => {
    if (!result || !groundTruth) return;
    setRunningReplay(true);
    try {
      const rows = await evaluateAllHammingModesOnMeasuredErrors({
        url: (result.decodedUrl || authenticUrl).trim(),
        privateKeyHex: officialKey.privateKeyHex,
        publicKeyHex: officialKey.publicKeyHex,
        measuredErrorMask: groundTruth.measuredErrorMask,
        alignedMargins: groundTruth.alignedMargins,
        interleave: gtInterleaveOverride,
        alignments: 100,
      });
      onUpdateVerify({ replayRows: rows });
    } catch (e) {
      setCameraError(e instanceof Error ? e.message : String(e));
    } finally {
      setRunningReplay(false);
    }
  };

  const handleSaveLog = () => {
    if (!result || !result.gridSize) return;
    const mode = result.detectedHammingMode ?? gtModeOverride;
    const isSimulation = sourceType === 'simulation';
    onAddExperimentLog({
      id: `${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
      timestamp: new Date().toLocaleString('ko-KR', {
        year: 'numeric',
        month: '2-digit',
        day: '2-digit',
        hour: '2-digit',
        minute: '2-digit',
        second: '2-digit',
      }),
      source: sourceType,
      scenario: logScenario,
      hammingMode: mode,
      qrVersion: result.qrVersion ?? 0,
      gridSize: result.gridSize,
      actualPrintMm: isSimulation ? '' : actualPrintMm.trim(),
      captureDistanceCm: isSimulation ? '' : captureDistanceCm.trim(),
      nativeQrCameraResult: isSimulation ? 'untested' : nativeQrCameraResult,
      status: result.status,
      decoderReportedCorrections: result.hammingErrorsCorrected,
      doubleErrorsDetected: result.doubleErrorsDetected,
      trueRawBitErrors: groundTruth ? groundTruth.totalRawBitErrors : null,
      trueRawBitTotal: groundTruth ? groundTruth.comparedBits : null,
      trueRawBerPct: groundTruth ? groundTruth.rawBerPct : null,
      meanConfidence: Math.round(result.meanOrientationConfidence * 1000) / 10,
      decodeMs: Math.round(result.decodeMs),
      note: logNote.trim() || sourceLabel,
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
              실시간 카메라보다 고화질 사진 촬영이 타원 기울기를 더 선명하게 읽을 수 있습니다.
            </p>
          </div>

          <div className="camera-box">
            <video
              ref={videoRef}
              className="camera-video"
              autoPlay
              playsInline
              muted
              aria-label="스마트폰 카메라 미리보기"
            />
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
                <span>실시간 카메라 · 고화질 사진 촬영 · 파일 업로드 · Ctrl+V 붙여넣기</span>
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
              {decoding ? '분석 중...' : cameraActive ? '지금 고화질 셔터' : '고화질 사진 촬영'}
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
            <div style={{ fontSize: '0.76rem', color: '#646e7f' }}>
              이 키가 진위 판정의 기준입니다. 키를 바꾸면 이전 판정 결과를 지우고 다시 확인합니다.
            </div>
            <textarea
              className="textarea mono"
              aria-label="신뢰 공개키"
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

      {/* Right: Verdict, Ground-Truth Real BER, Single-Photo Replay, Log Form & Pipeline */}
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

            {/* Report + Ground-Truth Real Bit Error + Single-Photo 6-Mode Replay */}
            <section className="surface stack">
              <div className="section-head">
                <h3 className="section-title">판독 리포트</h3>
                <span className="tag tag-neutral mono">{Math.round(result.decodeMs)} ms</span>
              </div>

              <div className="metrics">
                <div className="metric">
                  <div className="metric-k">감지 해밍</div>
                  <div className="metric-v mono">
                    {result.detectedHammingMode
                      ? HAMMING_MODES[result.detectedHammingMode].shortLabel
                      : '미검출'}
                  </div>
                </div>
                <div className="metric">
                  <div className="metric-k">디코더 보정 보고</div>
                  <div className="metric-v mono">
                    {result.hammingErrorsCorrected}건
                    {result.doubleErrorsDetected > 0 ? ` · DED ${result.doubleErrorsDetected}` : ''}
                  </div>
                </div>
                <div className="metric">
                  <div className="metric-k">평균 기울기 신호</div>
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

              {/* Ground-Truth Real Bit Error Measurement */}
              {result.rawBits && result.rawBits.length > 0 && (
                <div className="well stack-sm">
                  <div className="section-head">
                    <div>
                      <strong style={{ fontSize: '0.86rem' }}>
                        정답 대조 · 실제 원시 비트 오류 (Ground-Truth BER)
                      </strong>
                      <div style={{ fontSize: '0.76rem', color: '#646e7f' }}>
                        디코더 보고 수치가 아닌, 정답 QR 비트열과 칸 단위로 대조한 실제 오류 수입니다.
                      </div>
                    </div>
                  </div>

                  <div className="actions">
                    <select
                      className="select"
                      aria-label="정답 대조용 해밍코드"
                      style={{ width: 'auto', padding: '6px 10px', fontSize: '0.8rem', background: '#ffffff' }}
                      value={gtModeOverride}
                      onChange={(e) => setGtModeOverride(e.target.value as HammingMode)}
                    >
                      {HAMMING_MODE_LIST.map((m) => (
                        <option key={m.id} value={m.id}>
                          정답 기준: {m.shortLabel}
                        </option>
                      ))}
                    </select>
                    <label className="check-opt" style={{ fontSize: '0.8rem' }}>
                      <input
                        type="checkbox"
                        checked={gtInterleaveOverride}
                        onChange={(e) => setGtInterleaveOverride(e.target.checked)}
                      />
                      인터리빙
                    </label>
                    <button
                      type="button"
                      className="btn btn-sm"
                      style={{ background: '#ffffff' }}
                      onClick={handleManualGroundTruthCompare}
                    >
                      정답 대조 계산
                    </button>
                  </div>

                  {groundTruth ? (
                    <div className="stack-sm">
                      <div className="metrics">
                        <div className="metric" style={{ background: '#ffffff' }}>
                          <div className="metric-k">실제 원시 오류</div>
                          <div className="metric-v mono">
                            {groundTruth.totalRawBitErrors}/{groundTruth.comparedBits}b
                          </div>
                        </div>
                        <div className="metric" style={{ background: '#ffffff' }}>
                          <div className="metric-k">실측 BER</div>
                          <div className="metric-v mono">{groundTruth.rawBerPct}%</div>
                        </div>
                        <div className="metric" style={{ background: '#ffffff' }}>
                          <div className="metric-k">프리픽스 / 페이로드</div>
                          <div className="metric-v mono">
                            {groundTruth.prefixBitErrors}b / {groundTruth.payloadBitErrors}b
                          </div>
                        </div>
                        <div className="metric" style={{ background: '#ffffff' }}>
                          <div className="metric-k">블록 오류 (0/1/2+)</div>
                          <div className="metric-v mono">
                            {groundTruth.blocksWith0Err}/{groundTruth.blocksWith1Err}/
                            {groundTruth.blocksWith2PlusErr}
                          </div>
                        </div>
                      </div>

                      <div className="actions">
                        <button
                          type="button"
                          className="btn btn-dark btn-sm"
                          onClick={handleSinglePhotoReplay}
                          disabled={runningReplay}
                        >
                          {runningReplay
                            ? '6종 재현 중...'
                            : '이 사진의 실측 오류로 6종 해밍 비교'}
                        </button>
                      </div>

                      {replayRows && replayRows.length > 0 && (
                        <div className="table-scroll" style={{ background: '#e7ebf0' }}>
                          <table className="data-table">
                            <thead>
                              <tr>
                                <th>해밍코드</th>
                                <th>필요 QR</th>
                                <th>실측 오류 평균</th>
                                <th>성공률 (100정렬)</th>
                                <th>범위</th>
                              </tr>
                            </thead>
                            <tbody>
                              {replayRows.map((r) => (
                                <tr key={r.mode}>
                                  <td>
                                    <strong>{r.shortLabel}</strong>
                                  </td>
                                  <td className="mono">
                                    v{r.qrVersion} ({r.gridSize}×{r.gridSize})
                                  </td>
                                  <td className="mono">{r.avgTrueBitErrors}b</td>
                                  <td>
                                    <strong className="mono">
                                      {r.successRatePct}% ({r.successCount}/{r.alignmentsTested})
                                    </strong>
                                  </td>
                                  <td style={{ fontSize: '0.74rem', color: '#646e7f' }}>
                                    {r.directCoverage ? '직접 포함' : '순환 샘플'}
                                  </td>
                                </tr>
                              ))}
                            </tbody>
                          </table>
                        </div>
                      )}
                    </div>
                  ) : (
                    <div style={{ fontSize: '0.78rem', color: '#646e7f' }}>
                      위조·다른 키 QR이거나 URL/키가 다르면 자동 대조를 생략합니다. 정상 QR을 흐리게 찍어 실패한 경우에는 위 ‘정답 대조 계산’을 눌러 실제 오류 비트 수를 측정할 수 있습니다.
                    </div>
                  )}
                </div>
              )}

              {/* Manual Experimental Measurement Log Entry */}
              {result.gridSize && (
                <div className="well stack-sm">
                  <strong style={{ fontSize: '0.84rem' }}>
                    {sourceType === 'simulation' ? '검증 로그에 저장 (생성기 내부 검사)' : '실측 실험 기록표에 저장'}
                  </strong>
                  <div style={{ fontSize: '0.76rem', color: '#646e7f' }}>
                    {sourceType === 'simulation'
                      ? '생성 탭에서 만든 합성 이미지는 스마트폰 실측 자료와 분리해 저장합니다. 인쇄 크기와 기본 카메라 판정은 기록하지 않습니다.'
                      : '실제 출력물이나 스마트폰 사진만 인쇄 크기·촬영 거리와 함께 기록하세요.'}
                  </div>
                  <div className="choice-grid-2">
                    <div className="field">
                      <span className="field-head">실제 인쇄 크기 (mm · 자로 측정)</span>
                      <input
                        className="input mono"
                        aria-label="실제 인쇄 크기(mm)"
                        style={{ background: '#ffffff', padding: '7px 10px', fontSize: '0.82rem' }}
                        value={actualPrintMm}
                        onChange={(e) => setActualPrintMm(e.target.value)}
                        placeholder={sourceType === 'simulation' ? '시뮬레이션에서는 사용 안 함' : '예: 40 (미측정 시 공란)'}
                        disabled={sourceType === 'simulation'}
                      />
                    </div>
                    <div className="field">
                      <span className="field-head">촬영 거리 (cm)</span>
                      <input
                        className="input mono"
                        aria-label="촬영 거리(cm)"
                        style={{ background: '#ffffff', padding: '7px 10px', fontSize: '0.82rem' }}
                        value={captureDistanceCm}
                        onChange={(e) => setCaptureDistanceCm(e.target.value)}
                        placeholder={sourceType === 'simulation' ? '시뮬레이션에서는 사용 안 함' : '예: 15'}
                        disabled={sourceType === 'simulation'}
                      />
                    </div>
                  </div>

                  <div className="actions">
                    <select
                      className="select"
                      aria-label="실험 시나리오"
                      style={{
                        width: 'auto',
                        background: '#ffffff',
                        padding: '7px 10px',
                        fontSize: '0.8rem',
                      }}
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

                    <select
                      className="select"
                      aria-label="기본 카메라 QR 인식 여부"
                      style={{
                        width: 'auto',
                        background: '#ffffff',
                        padding: '7px 10px',
                        fontSize: '0.8rem',
                      }}
                      value={nativeQrCameraResult}
                      onChange={(e) =>
                        setNativeQrCameraResult(e.target.value as 'untested' | 'ok' | 'fail')
                      }
                      disabled={sourceType === 'simulation'}
                    >
                      <option value="untested">기본 카메라: 미확인</option>
                      <option value="ok">기본 카메라: URL 인식 성공</option>
                      <option value="fail">기본 카메라: 인식 실패</option>
                    </select>

                    <input
                      className="input"
                      aria-label="실험 메모"
                      style={{
                        flex: 1,
                        minWidth: 120,
                        background: '#ffffff',
                        padding: '7px 10px',
                        fontSize: '0.8rem',
                      }}
                      value={logNote}
                      onChange={(e) => setLogNote(e.target.value)}
                      placeholder="메모 (기종, 조명 등)"
                    />

                    <button type="button" className="btn btn-dark btn-sm" onClick={handleSaveLog}>
                      {savedFeedback ? '저장됨' : '기록 추가'}
                    </button>
                  </div>
                </div>
              )}
            </section>

            {result.unwarpedImage && (
              <section className="surface stack">
                <div>
                  <h3 className="section-title">전처리 · 투시 보정 · 타원 방향 맵</h3>
                  <p className="section-sub">파랑 0(/) · 주황 1(\) · 진할수록 기울기 신호가 강합니다.</p>
                </div>
                <div className="pipe-grid">
                  <div className="pipe-item">
                    <span className="pipe-label">1. 검출 4기준점</span>
                    <canvas
                      ref={origCanvasRef}
                      className="pipe-canvas"
                      role="img"
                      aria-label="QR 기준점 검출 결과"
                    />
                  </div>
                  <div className="pipe-item">
                    <span className="pipe-label">2. 호모그래피 정면화</span>
                    <canvas
                      ref={unwarpCanvasRef}
                      className="pipe-canvas"
                      role="img"
                      aria-label="호모그래피 투시 보정 결과"
                    />
                  </div>
                  <div className="pipe-item">
                    <span className="pipe-label">3. 2차 모멘트 복조</span>
                    <canvas
                      ref={orientCanvasRef}
                      className="pipe-canvas"
                      role="img"
                      aria-label="타원 방향 복조 결과"
                    />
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
