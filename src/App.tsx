import React, { useEffect, useState } from 'react';
import { BookOpen, FlaskConical, QrCode, ScanLine, ShieldCheck } from 'lucide-react';
import {
  generateRandomKeyPair,
  getDefaultAttackerKeyPair,
  getDefaultOfficialKeyPair,
  type AttackScenario,
  type ExperimentLogEntry,
  type HammingMode,
  type KeyPairInfo,
  type RawImage,
} from './sdmqr';
import { GenerateTab } from './components/GenerateTab';
import { VerifyTab } from './components/VerifyTab';
import { ExperimentLabTab } from './components/ExperimentLabTab';
import { ReportGuideTab } from './components/ReportGuideTab';

type TabId = 'generate' | 'verify' | 'experiment' | 'guide';

const LOGS_STORAGE_KEY = 'sdmqr_experiment_logs_v1';

export const App: React.FC = () => {
  const [tab, setTab] = useState<TabId>('generate');
  const [officialKey, setOfficialKey] = useState<KeyPairInfo | null>(null);
  const [attackerKey, setAttackerKey] = useState<KeyPairInfo | null>(null);
  const [defaultOfficialPubHex, setDefaultOfficialPubHex] = useState('');
  const [trustedPublicKeyHex, setTrustedPublicKeyHex] = useState('');

  const [authenticUrl, setAuthenticUrl] = useState(
    'https://school.example.kr/notice/verify?id=2026'
  );
  const [phishingUrl, setPhishingUrl] = useState(
    'https://schoo1-phish.bad/login?id=2026'
  );
  const [hammingMode, setHammingMode] = useState<HammingMode>('hamming15_11');

  const [incomingImage, setIncomingImage] = useState<{
    img: RawImage;
    label: string;
    scenario: AttackScenario;
    seq: number;
  } | null>(null);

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
      // ignore quota errors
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

  const handleSendToVerifier = (img: RawImage, label: string, scenario: AttackScenario) => {
    setIncomingImage((prev) => ({
      img,
      label,
      scenario,
      seq: (prev?.seq ?? 0) + 1,
    }));
    setTab('verify');
  };

  const handleAddLog = (entry: ExperimentLogEntry) => {
    setLogs((prev) => [entry, ...prev]);
  };

  const handleClearLogs = () => {
    setLogs([]);
  };

  if (!officialKey || !attackerKey) {
    return (
      <div style={{ padding: 40, textAlign: 'center', color: '#475569' }}>
        Ed25519 키 초기화 중...
      </div>
    );
  }

  return (
    <div className="app-shell">
      <header className="top-header">
        <div className="top-header-inner">
          <div className="brand-row">
            <div className="brand-icon">
              <ShieldCheck size={24} />
            </div>
            <div>
              <h1 className="brand-title">
                SDMQR Auth Studio
                <span className="brand-badge">큐싱 방지 타원 서명 QR</span>
              </h1>
              <p className="brand-sub">
                기울어진 타원(<code>/</code>=0 · <code>\</code>=1) 보조 채널 · Ed25519 전자서명 · 해밍/SECDED 오류정정 · 일반 QR 앱 100% 호환
              </p>
            </div>
          </div>
        </div>
      </header>

      <nav className="tab-bar-wrap">
        <div className="tab-bar">
          <button
            type="button"
            className={`tab-btn ${tab === 'generate' ? 'active' : ''}`}
            onClick={() => setTab('generate')}
          >
            <QrCode size={16} /> QR 생성 (4종 시나리오)
          </button>
          <button
            type="button"
            className={`tab-btn ${tab === 'verify' ? 'active' : ''}`}
            onClick={() => setTab('verify')}
          >
            <ScanLine size={16} /> 진위 검증 (카메라/사진)
          </button>
          <button
            type="button"
            className={`tab-btn ${tab === 'experiment' ? 'active' : ''}`}
            onClick={() => setTab('experiment')}
          >
            <FlaskConical size={16} /> 실험실 & CSV
            {logs.length > 0 && <span className="tab-count">{logs.length}</span>}
          </button>
          <button
            type="button"
            className={`tab-btn ${tab === 'guide' ? 'active' : ''}`}
            onClick={() => setTab('guide')}
          >
            <BookOpen size={16} /> 원리 & 역할분담
          </button>
        </div>
      </nav>

      <main className="main-content">
        {tab === 'generate' && (
          <GenerateTab
            officialKey={officialKey}
            attackerKey={attackerKey}
            onRegenerateOfficialKey={handleRegenerateOfficialKey}
            onResetDefaultKeys={handleResetDefaultKeys}
            authenticUrl={authenticUrl}
            setAuthenticUrl={setAuthenticUrl}
            phishingUrl={phishingUrl}
            setPhishingUrl={setPhishingUrl}
            hammingMode={hammingMode}
            setHammingMode={setHammingMode}
            onSendToVerifier={handleSendToVerifier}
          />
        )}

        {tab === 'verify' && (
          <VerifyTab
            trustedPublicKeyHex={trustedPublicKeyHex}
            setTrustedPublicKeyHex={setTrustedPublicKeyHex}
            defaultPublicKeyHex={defaultOfficialPubHex}
            incomingImage={incomingImage}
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
            logs={logs}
            onClearLogs={handleClearLogs}
          />
        )}

        {tab === 'guide' && <ReportGuideTab />}
      </main>

      <footer className="footer">
        SDMQR Qshing-Defense Research Prototype · ISO/IEC 18004 Backward-Compatible Tilted-Ellipse Digital Signature + Generalized Hamming/SECDED ECC
      </footer>
    </div>
  );
};

export default App;
