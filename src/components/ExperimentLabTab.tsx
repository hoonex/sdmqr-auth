import React, { useState } from 'react';
import {
  BarChart3,
  CheckCircle2,
  Download,
  FlaskConical,
  Play,
  ShieldAlert,
  Trash2,
  XCircle,
} from 'lucide-react';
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
  logs,
  onClearLogs,
}) => {
  const [stressLevel, setStressLevel] = useState<'mild' | 'moderate' | 'harsh'>('moderate');
  const [trials, setTrials] = useState<number>(6);
  const [runningBench, setRunningBench] = useState(false);
  const [benchProgress, setBenchProgress] = useState<string>('');
  const [benchRows, setBenchRows] = useState<HammingBenchmarkRow[] | null>(null);

  const [runningFour, setRunningFour] = useState(false);
  const [fourRows, setFourRows] = useState<FourCaseVerificationRow[] | null>(null);

  const handleRunBenchmark = async () => {
    setRunningBench(true);
    setBenchProgress('벤치마크 초기화 중...');
    // Yield to browser paint before heavy synchronous simulation
    await new Promise((r) => setTimeout(r, 40));
    try {
      const res = await runHammingComparisonBenchmark({
        url: authenticUrl,
        privateKeyHex: officialKey.privateKeyHex,
        publicKeyHex: officialKey.publicKeyHex,
        trialsPerMode: trials,
        stressLevel,
        onProgress: (done, total, label) => {
          setBenchProgress(`진행 중 (${done}/${total}): ${label}`);
        },
      });
      setBenchRows(res);
    } finally {
      setRunningBench(false);
      setBenchProgress('');
    }
  };

  const handleRunFourCase = async () => {
    setRunningFour(true);
    await new Promise((r) => setTimeout(r, 40));
    try {
      const res = await runFourCaseAttackVerification({
        authenticUrl,
        phishingUrl,
        officialPrivateKeyHex: officialKey.privateKeyHex,
        officialPublicKeyHex: officialKey.publicKeyHex,
        attackerPrivateKeyHex: attackerKey.privateKeyHex,
        hammingMode,
      });
      setFourRows(res);
    } finally {
      setRunningFour(false);
    }
  };

  const handleExportBenchCsv = () => {
    if (!benchRows) return;
    downloadCsv(
      `sdmqr-activity4-hamming-benchmark-${stressLevel}.csv`,
      [
        '해밍코드',
        '부호율(%)',
        'QR버전',
        '격자크기',
        '사용타원비트',
        '권장인쇄폭(mm)',
        '시행횟수',
        '성공횟수',
        '서명검증성공률(%)',
        '평균정정비트',
        '평균SECDED_2비트검출',
        '평균처리시간(ms)',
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
      `sdmqr-activity5-4case-attack-${hammingMode}.csv`,
      ['시나리오', '예상판정', '실제판정상태', '판독된URL', '평균타원신뢰도(%)', '정정오류(bit)', '테스트통과', '상세메시지'],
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
      'sdmqr-phone-experiment-logs.csv',
      ['시각', '입력경로', '시나리오', '해밍코드', 'QR버전', '격자', '권장인쇄(mm)', '판정결과', '정정오류(bit)', 'DED검출', '타원신뢰도(%)', '처리시간(ms)', '메모'],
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
      {/* Experiment 4: Hamming Code Comparison Benchmark */}
      <div className="card stack">
        <div className="card-header">
          <div>
            <h2 className="card-title">
              <BarChart3 size={18} color="#1d4ed8" /> 활동 4 · 해밍코드 6종 비교 실험 (성공률 vs QR 크기 vs 인쇄 크기)
            </h2>
            <p className="card-desc">
              기울기 왜곡·초점 흐림·조명 그림자·미세 얼룩을 동일 조건으로 적용해 해밍코드 강도별 서명 확인 성공률과 공간 효율을 정량 비교합니다.
            </p>
          </div>
          {benchRows && (
            <button type="button" className="btn btn-sm" onClick={handleExportBenchCsv}>
              <Download size={14} /> 결과 CSV 저장
            </button>
          )}
        </div>

        <div className="btn-row" style={{ alignItems: 'center' }}>
          <label className="checkbox-label">
            <span>촬영 열화 강도:</span>
            <select
              className="select"
              style={{ width: 'auto', padding: '7px 10px' }}
              value={stressLevel}
              onChange={(e) => setStressLevel(e.target.value as 'mild' | 'moderate' | 'harsh')}
            >
              <option value="mild">약함 (깨끗한 근접 촬영)</option>
              <option value="moderate">보통 (일반 실내 촬영 + 미세 얼룩, 추천)</option>
              <option value="harsh">가혹함 (심한 흐림 + 다중 얼룩)</option>
            </select>
          </label>

          <label className="checkbox-label">
            <span>방식당 시행 횟수:</span>
            <select
              className="select"
              style={{ width: 'auto', padding: '7px 10px' }}
              value={trials}
              onChange={(e) => setTrials(Number(e.target.value))}
            >
              <option value={4}>4회 (빠름)</option>
              <option value={6}>6회 (균형)</option>
              <option value={10}>10회 (정밀)</option>
            </select>
          </label>

          <button
            type="button"
            className="btn btn-primary"
            onClick={handleRunBenchmark}
            disabled={runningBench}
          >
            <Play size={15} /> {runningBench ? benchProgress || '실행 중...' : '6종 해밍 비교 실험 실행'}
          </button>
        </div>

        {benchRows && (
          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th>해밍코드 방식</th>
                  <th>부호율</th>
                  <th>QR 버전 / 크기</th>
                  <th>사용 비트</th>
                  <th>권장 인쇄 폭</th>
                  <th>서명 검증 성공률</th>
                  <th>평균 정정 비트</th>
                  <th>평균 DED 검출</th>
                </tr>
              </thead>
              <tbody>
                {benchRows.map((r) => (
                  <tr key={r.mode}>
                    <td>
                      <strong>{r.label}</strong>
                    </td>
                    <td className="mono">{r.codeRatePct}%</td>
                    <td className="mono">
                      v{r.qrVersion} ({r.gridSize}×{r.gridSize})
                    </td>
                    <td className="mono">{r.usedBits}b</td>
                    <td className="mono">{r.printMm} mm</td>
                    <td>
                      <div className="bar-track">
                        <div
                          className="bar-fill"
                          style={{
                            width: `${r.successRatePct}%`,
                            background:
                              r.successRatePct >= 80
                                ? '#059669'
                                : r.successRatePct >= 50
                                ? '#d97706'
                                : '#dc2626',
                          }}
                        />
                      </div>
                      <strong className="mono">
                        {r.successRatePct}% ({r.successCount}/{r.trials})
                      </strong>
                    </td>
                    <td className="mono">{r.avgErrorsCorrected} bit</td>
                    <td className="mono">{r.avgDoubleErrorsDetected}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* Experiment 5: 4-Case Qshing Attack Verification Matrix */}
      <div className="card stack">
        <div className="card-header">
          <div>
            <h2 className="card-title">
              <ShieldAlert size={18} color="#dc2626" /> 활동 5 · 4종 큐싱 공격 + 일반 QR 대조군 진위 판별 매트릭스
            </h2>
            <p className="card-desc">
              현재 선택된 해밍코드(<strong>{HAMMING_MODES[hammingMode].label}</strong>)로 4종 QR + 일반 사각형 QR을 생성하고 스마트폰 기울기/흐림 촬영을 시뮬레이션해 진위 구분 정확도를 검증합니다.
            </p>
          </div>
          <div className="btn-row">
            {fourRows && (
              <button type="button" className="btn btn-sm" onClick={handleExportFourCsv}>
                <Download size={14} /> CSV 저장
              </button>
            )}
            <button
              type="button"
              className="btn btn-emerald"
              onClick={handleRunFourCase}
              disabled={runningFour}
            >
              <FlaskConical size={15} /> {runningFour ? '5종 검증 실행 중...' : '4종 공격 + 일반 QR 일괄 검증'}
            </button>
          </div>
        </div>

        {fourRows && (
          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th>테스트 QR 종류</th>
                  <th>기대 판정</th>
                  <th>실제 검증 상태</th>
                  <th>판독된 URL</th>
                  <th>타원 신뢰도</th>
                  <th>정정 비트</th>
                  <th>구분 성공</th>
                </tr>
              </thead>
              <tbody>
                {fourRows.map((r) => (
                  <tr key={r.scenario}>
                    <td>
                      <strong>{r.label}</strong>
                    </td>
                    <td>
                      <span className={`pill ${r.expectedDecision === 'PASS' ? 'pill-green' : 'pill-red'}`}>
                        {r.expectedDecision === 'PASS' ? '진본 통과' : '위조 차단'}
                      </span>
                    </td>
                    <td>
                      <span
                        className={`pill mono ${
                          r.actualStatus === 'AUTHENTIC'
                            ? 'pill-green'
                            : r.actualStatus === 'UNTRUSTED_KEY'
                            ? 'pill-purple'
                            : r.actualStatus === 'NO_SECONDARY_CHANNEL'
                            ? 'pill-slate'
                            : 'pill-red'
                        }`}
                      >
                        {r.actualStatus}
                      </span>
                    </td>
                    <td className="mono" style={{ maxWidth: 260, overflow: 'hidden', textOverflow: 'ellipsis' }}>
                      {r.decodedUrl}
                    </td>
                    <td className="mono">{r.meanConfidencePct}%</td>
                    <td className="mono">{r.hammingErrorsCorrected}b</td>
                    <td>
                      {r.passedTest ? (
                        <span className="pill pill-green">
                          <CheckCircle2 size={13} /> PASS
                        </span>
                      ) : (
                        <span className="pill pill-red">
                          <XCircle size={13} /> FAIL
                        </span>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* Live Phone Scan Experiment Log */}
      <div className="card stack">
        <div className="card-header">
          <div>
            <h2 className="card-title">실제 스마트폰 촬영 실험 기록표 ({logs.length}건)</h2>
            <p className="card-desc">
              ‘진위 검증’ 탭에서 폰으로 직접 촬영·검증한 뒤 ‘실험 기록표에 저장’을 누르면 여기에 누적되며 CSV로 내보낼 수 있습니다.
            </p>
          </div>
          <div className="btn-row">
            <button
              type="button"
              className="btn btn-sm"
              onClick={handleExportLogsCsv}
              disabled={logs.length === 0}
            >
              <Download size={14} /> 실측 로그 CSV 저장
            </button>
            <button
              type="button"
              className="btn btn-sm"
              onClick={onClearLogs}
              disabled={logs.length === 0}
            >
              <Trash2 size={14} /> 초기화
            </button>
          </div>
        </div>

        {logs.length === 0 ? (
          <div style={{ padding: 20, textAlign: 'center', color: '#64748b', fontSize: '0.86rem' }}>
            아직 저장된 실측 기록이 없습니다. ‘진위 검증’ 탭에서 QR을 촬영하거나 업로드한 뒤 기록을 추가해보세요.
          </div>
        ) : (
          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th>시각</th>
                  <th>시나리오</th>
                  <th>해밍코드</th>
                  <th>QR 크기 / 인쇄</th>
                  <th>판정 결과</th>
                  <th>정정 오류</th>
                  <th>타원 신뢰도</th>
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
                      v{l.qrVersion} ({l.gridSize}×{l.gridSize}) · {l.printMm}mm
                    </td>
                    <td>
                      <span
                        className={`pill mono ${
                          l.status === 'AUTHENTIC'
                            ? 'pill-green'
                            : l.status === 'UNTRUSTED_KEY'
                            ? 'pill-purple'
                            : 'pill-red'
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
      </div>
    </div>
  );
};
