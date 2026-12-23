import React, { useEffect, useState } from 'react';
import {
  generateRandomKeyPair,
  getDefaultAttackerKeyPair,
  getDefaultOfficialKeyPair,
  type AttackScenario,
  type ExperimentLogEntry,
  type FourCaseVerificationRow,
  type GroundTruthComparison,
  type HammingBenchmarkRow,
  type HammingMode,
  type KeyPairInfo,
  type QrEccLevel,
  type RawImage,
  type SinglePhotoHammingReplayRow,
  type VerifyResult,
} from './sdmqr';
import { GenerateTab } from './components/GenerateTab';
import { VerifyTab, type PersistedVerifyState } from './components/VerifyTab';
import { ExperimentLabTab } from './components/ExperimentLabTab';
import { ReportGuideTab } from './components/ReportGuideTab';

type TabId = 'generate' | 'verify' | 'experiment' | 'guide';

const LOGS_STORAGE_KEY = 'sdmqr_experiment_logs_v2';

export const App: React.FC = () => {
  const [tab, setTab] = useState<TabId>('generate');
  const [officialKey, setOfficialKey] = useState<KeyPairInfo | null>(null);
  const [attackerKey, setAttackerKey] = useState<KeyPairInfo | null>(null);
  const [defaultOfficialPubHex, setDefaultOfficialPubHex] = useState('');
  const [trustedPublicKeyHex, setTrustedPublicKeyHex] = useState('');

  // Persisted Generate settings
  const [scenario, setScenario] = useState<AttackScenario>('normal');
  const [authenticUrl, setAuthenticUrl] = useState(
    'https://school.example.kr/notice/verify?id=2026'
  );
  const [phishingUrl, setPhishingUrl] = useState(
    'https://schoo1-phish.bad/login?id=2026'
  );
  const [hammingMode, setHammingMode] = useState<HammingMode>('hamming15_11');
  const [qrEcc, setQrEcc] = useState<QrEccLevel>('M');
  const [interleave, setInterleave] = useState(true);

  // Persisted Verify state
  const [verifyState, setVerifyState] = useState<PersistedVerifyState>({
    sourceType: 'photo',
    sourceLabel: '',
    lastRawImage: null,
    result: null,
    groundTruth: null,
    replayRows: null,
    logScenario: 'normal',
  });

  const [incomingImage, setIncomingImage] = useState<{
    img: RawImage;
    label: string;
    scenario: AttackScenario | 'unknown';
    seq: number;
  } | null>(null);

  // Persisted Experiment Lab state
  const [benchRows, setBenchRows] = useState<HammingBenchmarkRow[] | null>(null);
  const [fourRows, setFourRows] = useState<FourCaseVerificationRow[] | null>(null);

  const [logs, setLogs] = useState<ExperimentLogEntry[]>(() => {
    try {
      const saved = localStorage.getItem(LOGS_STORAGE_KEY);
      return saved ? (JSON.parse(saved) as ExperimentLogEntry[]) : [];
    } catch {
      return [];
    }
  });

  useEffect(() => {
    (async () => {
      const [off, att] = await Promise.all([
        getDefaultOfficialKeyPair(),
        getDefaultAttackerKeyPair(),
      ]);
      setOfficialKey(off);
      setAttackerKey(att);
      setDefaultOfficialPubHex(off.publicKeyHex);
      setTrustedPublicKeyHex(off.publicKeyHex);
    })();
  }, []);

  useEffect(() => {
    try {
      localStorage.setItem(LOGS_STORAGE_KEY, JSON.stringify(logs));
    } catch {
      // ignore storage quota errors
    }
  }, [logs]);

  const handleRegenerateOfficialKey = async () => {
    const fresh = await generateRandomKeyPair('새 공식 기관 키');
    setOfficialKey(fresh);
    setTrustedPublicKeyHex(fresh.publicKeyHex);
  };

  const handleResetDefaultKeys = async () => {
    const off = await getDefaultOfficialKeyPair();
    setOfficialKey(off);
    setTrustedPublicKeyHex(off.publicKeyHex);
  };

  const handleSendToVerifier = (
    img: RawImage,
    label: string,
    sc: AttackScenario | 'unknown'
  ) => {
    setIncomingImage((prev) => ({
      img,
      label,
      scenario: sc,
      seq: (prev?.seq ?? 0) + 1,
    }));
    setTab('verify');
  };

  const handleConsumeIncoming = () => {
    setIncomingImage(null);
  };

  const handleUpdateVerify = (
    next: Partial<PersistedVerifyState> & {
      result?: VerifyResult | null;
      groundTruth?: GroundTruthComparison | null;
      replayRows?: SinglePhotoHammingReplayRow[] | null;
    }
  ) => {
    setVerifyState((prev) => ({ ...prev, ...next }));
  };

  const handleAddLog = (entry: ExperimentLogEntry) => {
    setLogs((prev) => [entry, ...prev]);
  };

  const handleClearLogs = () => {
    setLogs([]);
  };

  if (!officialKey || !attackerKey) {
    return (
      <div className="main" style={{ paddingTop: 64, textAlign: 'center', color: '#646e7f' }}>
        초기화 중...
      </div>
    );
  }

  return (
    <div className="app-shell">
      <header className="top-nav">
        <div className="top-nav-inner">
          <div className="brand">
            <h1 className="brand-name">SDMQR</h1>
            <span className="brand-tag">타원 방향 전자서명 QR</span>
          </div>

          <nav className="seg-nav" aria-label="주요 메뉴">
            <button
              type="button"
              className={`seg-btn ${tab === 'generate' ? 'active' : ''}`}
              onClick={() => setTab('generate')}
            >
              생성
            </button>
            <button
              type="button"
              className={`seg-btn ${tab === 'verify' ? 'active' : ''}`}
              onClick={() => setTab('verify')}
            >
              검증
            </button>
            <button
              type="button"
              className={`seg-btn ${tab === 'experiment' ? 'active' : ''}`}
              onClick={() => setTab('experiment')}
            >
              실험
              {logs.length > 0 && <span className="seg-count">{logs.length}</span>}
            </button>
            <button
              type="button"
              className={`seg-btn ${tab === 'guide' ? 'active' : ''}`}
              onClick={() => setTab('guide')}
            >
              원리·역할
            </button>
          </nav>
        </div>
      </header>

      <main className="main">
        {tab === 'generate' && (
          <GenerateTab
            officialKey={officialKey}
            attackerKey={attackerKey}
            onRegenerateOfficialKey={handleRegenerateOfficialKey}
            onResetDefaultKeys={handleResetDefaultKeys}
            scenario={scenario}
            setScenario={setScenario}
            authenticUrl={authenticUrl}
            setAuthenticUrl={setAuthenticUrl}
            phishingUrl={phishingUrl}
            setPhishingUrl={setPhishingUrl}
            hammingMode={hammingMode}
            setHammingMode={setHammingMode}
            qrEcc={qrEcc}
            setQrEcc={setQrEcc}
            interleave={interleave}
            setInterleave={setInterleave}
            onSendToVerifier={handleSendToVerifier}
          />
        )}

        {tab === 'verify' && (
          <VerifyTab
            officialKey={officialKey}
            trustedPublicKeyHex={trustedPublicKeyHex}
            setTrustedPublicKeyHex={setTrustedPublicKeyHex}
            defaultPublicKeyHex={defaultOfficialPubHex}
            authenticUrl={authenticUrl}
            defaultHammingMode={hammingMode}
            defaultInterleave={interleave}
            incomingImage={incomingImage}
            onConsumeIncoming={handleConsumeIncoming}
            verifyState={verifyState}
            onUpdateVerify={handleUpdateVerify}
            onAddExperimentLog={handleAddLog}
          />
        )}

        {tab === 'experiment' && (
          <ExperimentLabTab
            officialKey={officialKey}
            attackerKey={attackerKey}
            authenticUrl={authenticUrl}
            phishingUrl={phishingUrl}
            hammingMode={hammingMode}
            interleave={interleave}
            benchRows={benchRows}
            setBenchRows={setBenchRows}
            fourRows={fourRows}
            setFourRows={setFourRows}
            logs={logs}
            onClearLogs={handleClearLogs}
          />
        )}

        {tab === 'guide' && <ReportGuideTab />}
      </main>
    </div>
  );
};

export default App;
