import React, { useRef, useState } from 'react';
import {
  HAMMING_MODES,
  runFourCaseAttackVerification,
  runHammingComparisonBenchmark,
  type ExperimentLogEntry,
  type FourCaseVerificationRow,
  type HammingBenchmarkRow,
  type HammingMode,
  type KeyPairInfo,
} from '../sdmqr';

interface ExperimentLabTabProps {
  officialKey: KeyPairInfo;
  attackerKey: KeyPairInfo;
  authenticUrl: string;
  phishingUrl: string;
  hammingMode: HammingMode;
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

export const ExperimentLabTab: React.FC<ExperimentLabTabProps> = ({
  officialKey,
  attackerKey,
  authenticUrl,
  phishingUrl,
  hammingMode,
  benchRows,
  setBenchRows,
  fourRows,
  setFourRows,
  logs,
  onClearLogs,
}) => {
  const [stressLevel, setStressLevel] = useState<'mild' | 'moderate' | 'harsh'>('moderate');
  const [trials, setTrials] = useState<number>(6);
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
      });
      setFourRows(res);
    } catch (e) {
      setExpError(e instanceof Error ? e.message : String(e));
    } finally {
      setRunningFour(false);
    }
  };

  const handleExportBenchCsv = () => {
    if (!benchRows || benchRows.length === 0) return;
    downloadCsv(
      `sdmqr-hamming-benchmark-${stressLevel}.csv`,
      [
        '해밍코드',
        '부호율(%)',
        'QR버전',
        '격자크기',
        '사용비트',
        '권장인쇄(mm)',
        '시행횟수',
        '성공횟수',
        '성공률(%)',
        '평균정정비트',
        '평균DED검출',
        '평균시간(ms)',
      ],
      benchRows.map((r) => [
        r.label,
        r.codeRatePct,
        `v${r.qrVersion}`,
        `${r.gridSize}x${r.gridSize}`,
        r.usedBits,
        r.printMm,
        r.trials,
        r.successCount,
        r.successRatePct,
        r.avgErrorsCorrected,
        r.avgDoubleErrorsDetected,
        r.avgDecodeMs,
      ])
    );
  };

  const handleExportFourCsv = () => {
    if (!fourRows) return;
    downloadCsv(
      `sdmqr-4case-attack-${hammingMode}.csv`,
      ['시나리오', '예상', '실제상태', '판독URL', '타원신뢰도(%)', '정정비트', '통과', '상세'],
      fourRows.map((r) => [
        r.label,
        r.expectedDecision,
        r.actualStatus,
        r.decodedUrl,
        r.meanConfidencePct,
        r.hammingErrorsCorrected,
        r.passedTest ? 'PASS' : 'FAIL',
        r.summary,
      ])
    );
  };

  const handleExportLogsCsv = () => {
    if (logs.length === 0) return;
    downloadCsv(
      'sdmqr-phone-logs.csv',
      ['시각', '경로', '시나리오', '해밍코드', '버전', '격자', '인쇄(mm)', '판정', '정정비트', 'DED', '신뢰도(%)', '시간(ms)', '메모'],
      logs.map((l) => [
        l.timestamp,
        l.source,
        l.scenario,
        HAMMING_MODES[l.hammingMode].shortLabel,
        `v${l.qrVersion}`,
        `${l.gridSize}x${l.gridSize}`,
        l.printMm,
        l.status,
        l.hammingErrorsCorrected,
        l.doubleErrorsDetected,
        l.meanConfidence,
        l.decodeMs,
        l.note,
      ])
    );
  };

  return (
    <div className="stack">
      {expError && (
        <div className="verdict verdict-SIGNATURE_MISMATCH">
          <p className="verdict-desc">{expError}</p>
        </div>
      )}

      {/* Activity 4: Hamming Code Comparison */}
      <section className="surface stack">
        <div className="section-head">
          <div>
            <h2 className="section-title">해밍코드 6종 비교 실험</h2>
            <p className="section-sub">
              기울기·흐림·노이즈·미세 얼룩 조건에서 성공률, QR 크기, 권장 인쇄 크기(mm)를 비교합니다.
            </p>
          </div>
          {benchRows && benchRows.length > 0 && (
            <button type="button" className="btn btn-sm" onClick={handleExportBenchCsv}>
              CSV 저장
            </button>
          )}
        </div>

        <div className="actions">
          <select
            className="select"
            style={{ width: 'auto', padding: '8px 12px', fontSize: '0.84rem' }}
            value={stressLevel}
            onChange={(e) => setStressLevel(e.target.value as 'mild' | 'moderate' | 'harsh')}
            disabled={runningBench}
          >
            <option value="mild">열화: 약함</option>
            <option value="moderate">열화: 보통 (추천)</option>
            <option value="harsh">열화: 가혹함</option>
          </select>

          <select
            className="select"
            style={{ width: 'auto', padding: '8px 12px', fontSize: '0.84rem' }}
            value={trials}
            onChange={(e) => setTrials(Number(e.target.value))}
            disabled={runningBench}
          >
            <option value={4}>4회 시행</option>
            <option value={6}>6회 시행</option>
            <option value={10}>10회 시행</option>
          </select>

          {!runningBench ? (
            <button type="button" className="btn btn-dark" onClick={handleRunBenchmark}>
              비교 실험 실행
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
                  <th>QR 크기</th>
                  <th>비트</th>
                  <th>권장 인쇄</th>
                  <th>검증 성공률</th>
                  <th>평균 정정</th>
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
                    <td className="mono">{r.printMm} mm</td>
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
                    <td className="mono">{r.avgErrorsCorrected}b</td>
                    <td className="mono">{r.avgDoubleErrorsDetected}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      {/* Activity 5: 4-Case Attack Matrix */}
      <section className="surface stack">
        <div className="section-head">
          <div>
            <h2 className="section-title">4종 큐싱 공격 · 일반 QR 대조 검증</h2>
            <p className="section-sub">
              선택된 해밍코드({HAMMING_MODES[hammingMode].shortLabel})로 5종 촬영 시뮬레이션을 일괄 판별합니다.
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
              {runningFour ? '검증 중...' : '5종 일괄 검증'}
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
                  <th>신뢰도</th>
                  <th>정정</th>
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
                    <td className="mono">{r.hammingErrorsCorrected}b</td>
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

      {/* Phone Scan Logs */}
      <section className="surface stack">
        <div className="section-head">
          <div>
            <h2 className="section-title">스마트폰 실측 기록 ({logs.length}건)</h2>
            <p className="section-sub">검증 탭에서 ‘기록 추가’를 누르면 여기에 누적됩니다.</p>
          </div>
          <div className="actions">
            <button
              type="button"
              className="btn btn-sm"
              onClick={handleExportLogsCsv}
              disabled={logs.length === 0}
            >
              CSV 저장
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

        {logs.length === 0 ? (
          <div className="well" style={{ textAlign: 'center', color: '#646e7f', fontSize: '0.84rem' }}>
            아직 저장된 실측 기록이 없습니다.
          </div>
        ) : (
          <div className="table-scroll">
            <table className="data-table">
              <thead>
                <tr>
                  <th>시각</th>
                  <th>시나리오</th>
                  <th>해밍코드</th>
                  <th>크기 · 인쇄</th>
                  <th>판정</th>
                  <th>정정</th>
                  <th>신뢰도</th>
                  <th>메모</th>
                </tr>
              </thead>
              <tbody>
                {logs.map((l) => (
                  <tr key={l.id}>
                    <td className="mono">{l.timestamp}</td>
                    <td>{l.scenario}</td>
                    <td className="mono">{HAMMING_MODES[l.hammingMode].shortLabel}</td>
                    <td className="mono">
                      v{l.qrVersion} · {l.printMm}mm
                    </td>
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
                    <td className="mono">{l.hammingErrorsCorrected}b</td>
                    <td className="mono">{l.meanConfidence}%</td>
                    <td>{l.note}</td>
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
