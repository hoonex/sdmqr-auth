import React, { useRef, useState } from 'react';
import {
  HAMMING_MODES,
  runFourCaseAttackVerification,
  runHammingComparisonBenchmark,
  SIMULATION_PRESETS,
  type ExperimentLogEntry,
  type FourCaseVerificationRow,
  type HammingBenchmarkRow,
  type HammingMode,
  type KeyPairInfo,
  type SimulationStressLevel,
} from '../sdmqr';

interface ExperimentLabTabProps {
  officialKey: KeyPairInfo;
  attackerKey: KeyPairInfo;
  authenticUrl: string;
  phishingUrl: string;
  hammingMode: HammingMode;
  interleave: boolean;
  benchRows: HammingBenchmarkRow[] | null;
  setBenchRows: (rows: HammingBenchmarkRow[] | null) => void;
  fourRows: FourCaseVerificationRow[] | null;
  setFourRows: (rows: FourCaseVerificationRow[] | null) => void;
  logs: ExperimentLogEntry[];
  onClearLogs: () => void;
}

function downloadCsv(filename: string, headers: string[], rows: (string | number)[][]) {
  const esc = (v: string | number) => {
    const s = String(v);
    return /[",\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
  };
  const lines = [headers.map(esc).join(','), ...rows.map((r) => r.map(esc).join(','))];
  const blob = new Blob(['\uFEFF' + lines.join('\n')], { type: 'text/csv;charset=utf-8;' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

const NATIVE_CAM_LABEL: Record<ExperimentLogEntry['nativeQrCameraResult'], string> = {
  untested: '미확인',
  ok: '인식 성공',
  fail: '실패',
};

export const ExperimentLabTab: React.FC<ExperimentLabTabProps> = ({
  officialKey,
  attackerKey,
  authenticUrl,
  phishingUrl,
  hammingMode,
  interleave,
  benchRows,
  setBenchRows,
  fourRows,
  setFourRows,
  logs,
  onClearLogs,
}) => {
  const measuredLogs = logs.filter((entry) => entry.source !== 'simulation');
  const simulationLogs = logs.filter((entry) => entry.source === 'simulation');
  const [stressLevel, setStressLevel] = useState<SimulationStressLevel>('moderate');
  const [trials, setTrials] = useState<number>(20);
  const [runningBench, setRunningBench] = useState(false);
  const [benchProgress, setBenchProgress] = useState<string>('');
  const [runningFour, setRunningFour] = useState(false);
  const [expError, setExpError] = useState<string | null>(null);
  const cancelBenchRef = useRef(false);

  const handleRunBenchmark = async () => {
    if (!authenticUrl.trim()) {
      setExpError('생성 탭에 공식 URL을 먼저 입력해주세요.');
      return;
    }
    setExpError(null);
    cancelBenchRef.current = false;
    setRunningBench(true);
    setBenchRows([]);
    setBenchProgress('준비 중...');
    try {
      const res = await runHammingComparisonBenchmark({
        url: authenticUrl.trim(),
        privateKeyHex: officialKey.privateKeyHex,
        publicKeyHex: officialKey.publicKeyHex,
        trialsPerMode: trials,
        stressLevel,
        onProgress: (done, total, label) => {
          setBenchProgress(`${done}/${total} · ${label}`);
        },
        onRowComplete: (_row, allSoFar) => {
          setBenchRows(allSoFar);
        },
        shouldCancel: () => cancelBenchRef.current,
      });
      setBenchRows(res);
    } catch (e) {
      setExpError(e instanceof Error ? e.message : String(e));
    } finally {
      setRunningBench(false);
      setBenchProgress('');
    }
  };

  const handleCancelBenchmark = () => {
    cancelBenchRef.current = true;
  };

  const handleRunFourCase = async () => {
    if (!authenticUrl.trim() || !phishingUrl.trim()) {
      setExpError('생성 탭에 공식 URL과 변조 URL을 모두 입력해주세요.');
      return;
    }
    setExpError(null);
    setRunningFour(true);
    try {
      const res = await runFourCaseAttackVerification({
        authenticUrl: authenticUrl.trim(),
        phishingUrl: phishingUrl.trim(),
        officialPrivateKeyHex: officialKey.privateKeyHex,
        officialPublicKeyHex: officialKey.publicKeyHex,
        attackerPrivateKeyHex: attackerKey.privateKeyHex,
        hammingMode,
        interleave,
      });
      setFourRows(res);
    } catch (e) {
      setExpError(e instanceof Error ? e.message : String(e));
    } finally {
      setRunningFour(false);
    }
  };

  const handleExportLogsCsv = () => {
    if (measuredLogs.length === 0) return;
    downloadCsv(
      'sdmqr-measured-phone-logs.csv',
      [
        '시각',
        '입력경로',
        '시나리오',
        '해밍코드',
        'QR버전',
        '격자크기',
        '실제인쇄크기(mm)',
        '촬영거리(cm)',
        '기본카메라QR인식',
        '판정',
        '실측원시비트오류(bit)',
        '비교비트수',
        '실측BER(%)',
        '디코더보정보고(건)',
        'DED검출',
        '평균기울기신호(%)',
        '처리시간(ms)',
        '메모',
      ],
      measuredLogs.map((l) => [
        l.timestamp,
        l.source,
        l.scenario,
        HAMMING_MODES[l.hammingMode].shortLabel,
        `v${l.qrVersion}`,
        `${l.gridSize}x${l.gridSize}`,
        l.actualPrintMm || '-',
        l.captureDistanceCm || '-',
        NATIVE_CAM_LABEL[l.nativeQrCameraResult],
        l.status,
        l.trueRawBitErrors ?? '-',
        l.trueRawBitTotal ?? '-',
        l.trueRawBerPct ?? '-',
        l.decoderReportedCorrections,
        l.doubleErrorsDetected,
        l.meanConfidence,
        l.decodeMs,
        l.note,
      ])
    );
  };

  const handleExportBenchCsv = () => {
    if (!benchRows || benchRows.length === 0) return;
    const presetDesc = SIMULATION_PRESETS[stressLevel].summary;
    downloadCsv(
      `sdmqr-SIMULATION-hamming-${stressLevel}-n${trials}.csv`,
      [
        '구분',
        '시뮬레이션조건',
        '해밍코드',
        '부호율(%)',
        'QR버전',
        '격자크기',
        '사용비트',
        '시행횟수',
        '성공횟수',
        '시뮬레이션성공률(%)',
        '평균실제원시오류(bit)',
        '평균실제BER(%)',
        '평균디코더보고(건)',
        '평균DED검출',
      ],
      benchRows.map((r) => [
        '광학시뮬레이션',
        presetDesc,
        r.label,
        r.codeRatePct,
        `v${r.qrVersion}`,
        `${r.gridSize}x${r.gridSize}`,
        r.usedBits,
        r.trials,
        r.successCount,
        r.successRatePct,
        r.avgTrueRawBitErrors,
        r.avgTrueRawBerPct,
        r.avgDecoderReports,
        r.avgDoubleErrorsDetected,
      ])
    );
  };

  const handleExportFourCsv = () => {
    if (!fourRows) return;
    downloadCsv(
      `sdmqr-SIMULATION-4case-${hammingMode}.csv`,
      [
        '구분',
        '시나리오',
        '예상',
        '실제상태',
        '판독URL',
        '평균기울기신호(%)',
        '디코더보고(건)',
        '통과',
        '상세',
      ],
      fourRows.map((r) => [
        '광학시뮬레이션',
        r.label,
        r.expectedDecision,
        r.actualStatus,
        r.decodedUrl,
        r.meanConfidencePct,
        r.decoderReports,
        r.passedTest ? 'PASS' : 'FAIL',
        r.summary,
      ])
    );
  };

  const activePreset = SIMULATION_PRESETS[stressLevel];

  return (
    <div className="stack">
      {expError && (
        <div className="verdict verdict-SIGNATURE_MISMATCH">
          <p className="verdict-desc">{expError}</p>
        </div>
      )}

      {/* Section 1 (Primary for Report): Real Measured Smartphone Logs */}
      <section className="surface stack">
        <div className="section-head">
          <div>
            <h2 className="section-title">스마트폰 실측 실험 기록표 ({measuredLogs.length}건 · 보고서 주 데이터)</h2>
            <p className="section-sub">
              검증 탭에서 실제 인쇄 크기(mm), 촬영 거리(cm), 기본 카메라 호환 여부, 정답 대조 실측 BER을 기록한 데이터입니다.
            </p>
          </div>
          <div className="actions">
            <button
              type="button"
              className="btn btn-sm"
              onClick={handleExportLogsCsv}
              disabled={measuredLogs.length === 0}
            >
              실측 CSV 저장
            </button>
            <button
              type="button"
              className="btn btn-sm"
              onClick={onClearLogs}
              disabled={logs.length === 0}
            >
              초기화
            </button>
          </div>
        </div>

        {measuredLogs.length === 0 ? (
          <div className="well" style={{ textAlign: 'center', color: '#646e7f', fontSize: '0.84rem' }}>
            아직 저장된 실측 기록이 없습니다. 검증 탭에서 실제 출력물이나 화면 QR을 촬영한 뒤 인쇄 크기(mm)·거리(cm)를 적어 저장하세요.
          </div>
        ) : (
          <div className="table-scroll">
            <table className="data-table">
              <thead>
                <tr>
                  <th>시각</th>
                  <th>시나리오</th>
                  <th>해밍</th>
                  <th>QR 격자</th>
                  <th>실제 인쇄</th>
                  <th>거리</th>
                  <th>기본 카메라</th>
                  <th>판정</th>
                  <th>실측 오류 (BER)</th>
                  <th>디코더 보고</th>
                  <th>메모</th>
                </tr>
              </thead>
              <tbody>
                {measuredLogs.map((l) => (
                  <tr key={l.id}>
                    <td className="mono">{l.timestamp}</td>
                    <td>{l.scenario}</td>
                    <td className="mono">{HAMMING_MODES[l.hammingMode].shortLabel}</td>
                    <td className="mono">
                      v{l.qrVersion} ({l.gridSize}×{l.gridSize})
                    </td>
                    <td className="mono">{l.actualPrintMm ? `${l.actualPrintMm} mm` : '-'}</td>
                    <td className="mono">
                      {l.captureDistanceCm ? `${l.captureDistanceCm} cm` : '-'}
                    </td>
                    <td>{NATIVE_CAM_LABEL[l.nativeQrCameraResult]}</td>
                    <td>
                      <span
                        className={`tag mono ${
                          l.status === 'AUTHENTIC'
                            ? 'tag-ok'
                            : l.status === 'UNTRUSTED_KEY'
                            ? 'tag-purple'
                            : 'tag-bad'
                        }`}
                      >
                        {l.status}
                      </span>
                    </td>
                    <td className="mono">
                      {l.trueRawBitErrors !== null
                        ? `${l.trueRawBitErrors}b (${l.trueRawBerPct}%)`
                        : '-'}
                    </td>
                    <td className="mono">{l.decoderReportedCorrections}건</td>
                    <td>{l.note}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
        {simulationLogs.length > 0 && (
          <div className="note-bar" style={{ fontSize: '0.78rem' }}>
            생성 탭 내부 검증 로그 {simulationLogs.length}건은 스마트폰 실측 표에서 제외했습니다. 아래 광학 시뮬레이션 결과와 함께 참고할 수 있습니다.
          </div>
        )}
      </section>

      {/* Section 2: Transparent Optical Simulation — Hamming Comparison */}
      <section className="surface stack">
        <div className="section-head">
          <div>
            <h2 className="section-title">[광학 시뮬레이션] 해밍코드 6종 비교 (보조 검증용)</h2>
            <p className="section-sub">
              합성 열화 영상에서의 참고용 수치입니다. 보고서에 인용할 때는 시뮬레이션 결과임과 아래 파라미터를 함께 밝혀야 합니다.
            </p>
          </div>
          {benchRows && benchRows.length > 0 && (
            <button type="button" className="btn btn-sm" onClick={handleExportBenchCsv}>
              시뮬레이션 CSV
            </button>
          )}
        </div>

        <div className="note-bar mono" style={{ fontSize: '0.78rem' }}>
          조건 ({activePreset.label}): {activePreset.summary}
        </div>

        <div className="actions">
          <select
            className="select"
            style={{ width: 'auto', padding: '8px 12px', fontSize: '0.84rem' }}
            value={stressLevel}
            onChange={(e) => setStressLevel(e.target.value as SimulationStressLevel)}
            disabled={runningBench}
          >
            <option value="mild">합성 열화: 약함</option>
            <option value="moderate">합성 열화: 보통</option>
            <option value="harsh">합성 열화: 가혹함</option>
          </select>

          <select
            className="select"
            style={{ width: 'auto', padding: '8px 12px', fontSize: '0.84rem' }}
            value={trials}
            onChange={(e) => setTrials(Number(e.target.value))}
            disabled={runningBench}
          >
            <option value={10}>10회 시행</option>
            <option value={20}>20회 시행 (기본)</option>
            <option value={30}>30회 시행</option>
          </select>

          {!runningBench ? (
            <button type="button" className="btn btn-dark" onClick={handleRunBenchmark}>
              시뮬레이션 실행
            </button>
          ) : (
            <>
              <button type="button" className="btn btn-danger" onClick={handleCancelBenchmark}>
                중단
              </button>
              <span className="mono" style={{ fontSize: '0.8rem', color: '#646e7f' }}>
                {benchProgress}
              </span>
            </>
          )}
        </div>

        {benchRows && benchRows.length > 0 && (
          <div className="table-scroll">
            <table className="data-table">
              <thead>
                <tr>
                  <th>해밍코드</th>
                  <th>부호율</th>
                  <th>QR 격자</th>
                  <th>사용 비트</th>
                  <th>성공률 (시뮬레이션)</th>
                  <th>실제 원시 오류 (BER)</th>
                  <th>디코더 보고</th>
                  <th>DED</th>
                </tr>
              </thead>
              <tbody>
                {benchRows.map((r) => (
                  <tr key={r.mode}>
                    <td>
                      <strong>{r.shortLabel}</strong>
                    </td>
                    <td className="mono">{r.codeRatePct}%</td>
                    <td className="mono">
                      v{r.qrVersion} ({r.gridSize}×{r.gridSize})
                    </td>
                    <td className="mono">{r.usedBits}b</td>
                    <td>
                      <div className="bar-bg">
                        <div
                          className="bar-val"
                          style={{
                            width: `${r.successRatePct}%`,
                            background:
                              r.successRatePct >= 80
                                ? '#0c6b3f'
                                : r.successRatePct >= 50
                                ? '#9a5204'
                                : '#b42318',
                          }}
                        />
                      </div>
                      <strong className="mono">
                        {r.successRatePct}% ({r.successCount}/{r.trials})
                      </strong>
                    </td>
                    <td className="mono">
                      {r.avgTrueRawBitErrors}b ({r.avgTrueRawBerPct}%)
                    </td>
                    <td className="mono">{r.avgDecoderReports}건</td>
                    <td className="mono">{r.avgDoubleErrorsDetected}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      {/* Section 3: Optical Simulation — 4-Case Attack Verification */}
      <section className="surface stack">
        <div className="section-head">
          <div>
            <h2 className="section-title">[광학 시뮬레이션] 4종 공격 · 일반 QR 일괄 검증</h2>
            <p className="section-sub">
              선택된 해밍코드({HAMMING_MODES[hammingMode].shortLabel}, 인터리빙 {interleave ? '켬' : '끔'})의 합성 촬영 테스트입니다.
            </p>
          </div>
          <div className="actions">
            {fourRows && (
              <button type="button" className="btn btn-sm" onClick={handleExportFourCsv}>
                CSV 저장
              </button>
            )}
            <button
              type="button"
              className="btn btn-dark"
              onClick={handleRunFourCase}
              disabled={runningFour}
            >
              {runningFour ? '검증 중...' : '5종 시뮬레이션 실행'}
            </button>
          </div>
        </div>

        {fourRows && (
          <div className="table-scroll">
            <table className="data-table">
              <thead>
                <tr>
                  <th>대상 QR</th>
                  <th>기대</th>
                  <th>실제 판정</th>
                  <th>판독 URL</th>
                  <th>기울기 신호</th>
                  <th>디코더 보고</th>
                  <th>결과</th>
                </tr>
              </thead>
              <tbody>
                {fourRows.map((r) => (
                  <tr key={r.scenario}>
                    <td>
                      <strong>{r.label}</strong>
                    </td>
                    <td>
                      <span className={`tag ${r.expectedDecision === 'PASS' ? 'tag-ok' : 'tag-bad'}`}>
                        {r.expectedDecision === 'PASS' ? '통과' : '차단'}
                      </span>
                    </td>
                    <td>
                      <span
                        className={`tag mono ${
                          r.actualStatus === 'AUTHENTIC'
                            ? 'tag-ok'
                            : r.actualStatus === 'UNTRUSTED_KEY'
                            ? 'tag-purple'
                            : r.actualStatus === 'NO_SECONDARY_CHANNEL'
                            ? 'tag-neutral'
                            : 'tag-bad'
                        }`}
                      >
                        {r.actualStatus}
                      </span>
                    </td>
                    <td
                      className="mono"
                      style={{ maxWidth: 250, overflow: 'hidden', textOverflow: 'ellipsis' }}
                    >
                      {r.decodedUrl}
                    </td>
                    <td className="mono">{r.meanConfidencePct}%</td>
                    <td className="mono">{r.decoderReports}건</td>
                    <td>
                      <span className={`tag ${r.passedTest ? 'tag-ok' : 'tag-bad'}`}>
                        {r.passedTest ? 'PASS' : 'FAIL'}
                      </span>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </div>
  );
};
