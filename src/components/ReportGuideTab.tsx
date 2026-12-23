import React from 'react';
import { AlertCircle, BookOpen, GitBranch, Layers, Users } from 'lucide-react';

export const ReportGuideTab: React.FC = () => {
  return (
    <div className="stack">
      {/* 2-Person Role Division */}
      <div className="card stack">
        <div>
          <h2 className="card-title">
            <Users size={18} color="#1d4ed8" /> 보고서용 2인 역할분담 추천안
          </h2>
          <p className="card-desc">
            동기·선행연구 조사는 공동으로 진행하고, <strong>영상 전처리 + 해밍 오류정정(친구)</strong>과{' '}
            <strong>전자서명 암호학 + SDMQR 타원 변·복조 + 큐싱 공격 실험·웹 통합(본인)</strong>으로 나누면 역할 경계와 기여도가 매우 깔끔합니다.
          </p>
        </div>

        <div className="callout">
          <strong>공동 수행 (동기 & 선행연구):</strong> 이전 활동(QR 구조·해밍코드)에서 출발한 “QR은 출처를 증명할 수 없어 큐싱에 취약하다”는 문제 제기, SDMQR 선행연구 조사, 최종 보고서 결론·한계 정리.
        </div>

        <div className="role-grid">
          <div className="role-card friend">
            <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 8 }}>
              <strong style={{ fontSize: '0.98rem', color: '#1e40af' }}>
                팀원 A (친구) — 영상 전처리 & 해밍 오류정정
              </strong>
              <span className="pill pill-slate">전처리 · ECC · 활동 4</span>
            </div>
            <ul className="role-list">
              <li>
                <strong>촬영 영상 전처리:</strong> 다중 해상도 노이즈 제거(3×3/5×5 평활화), QR 4기준점 검출,
                <strong> 호모그래피(Homography) 투시 보정</strong>으로 기울어진 촬영 사진을 정면화 (`vision.ts`).
              </li>
              <li>
                <strong>해밍코드·SECDED 구현:</strong> Raw / Hamming(31,26) / (15,11) / (7,4) / SECDED(8,4) /
                반복 결합 부호 설계 및 <strong>블록 인터리빙</strong>으로 국소 얼룩 오류 분산 (`hamming.ts`).
              </li>
              <li>
                <strong>활동 4 정량 비교 실험:</strong> 해밍코드 종류별 <strong>서명 확인 성공률 · QR 버전/크기 · 권장 인쇄 크기(mm)</strong> 트레이드오프 표·그래프 작성.
              </li>
            </ul>
          </div>

          <div className="role-card mine">
            <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 8 }}>
              <strong style={{ fontSize: '0.98rem', color: '#065f46' }}>
                팀원 B (본인) — 전자서명 · 타원 변복조 · 공격 검증 & 통합
              </strong>
              <span className="pill pill-green">암호 · SDMQR · 활동 5</span>
            </div>
            <ul className="role-list">
              <li>
                <strong>Ed25519 전자서명 & 키 설계:</strong> QR 공간 제약을 고려해 RSA(2048비트) 대신 512비트 초소형
                <strong> Ed25519</strong> 채택, 48비트 SECDED 자체 헤더(KeyID·모드 식별) 설계 (`crypto.ts`, `qrLayout.ts`).
              </li>
              <li>
                <strong>SDMQR 타원 변조 & 2차 중심 모멘트 복조:</strong> ISO 기능 패턴은 사각형으로 보존해{' '}
                <strong>일반 QR 앱 100% 하위 호환</strong>을 유지하고, 데이터 모듈만 ±45° 타원(<code>/</code>=0, <code>\</code>=1)으로 변조 후{' '}
                <code>r = 2μ₁₁/(μ₂₀+μ₀₂)</code>로 복조 (`encoder.ts`, `renderer.ts`).
              </li>
              <li>
                <strong>활동 5 큐싱 공격 검증 & 웹 앱 통합:</strong> 4종 QR(정상 / 주소 변조 / 서명 위조 / 다른 키) + 일반 QR 대조군 촬영 실험 및 스마트폰 실시간 검증 웹앱 구축.
              </li>
            </ul>
          </div>
        </div>
      </div>

      {/* Technical Architecture */}
      <div className="card stack">
        <h2 className="card-title">
          <Layers size={18} color="#059669" /> 핵심 동작 원리 (이중 채널 SDMQR 아키텍처)
        </h2>

        <div className="table-wrap">
          <table className="data-table">
            <thead>
              <tr>
                <th>단계</th>
                <th>처리 내용</th>
                <th>적용 기술 / 수식</th>
              </tr>
            </thead>
            <tbody>
              <tr>
                <td><strong>1. 전자서명 생성</strong></td>
                <td>QR의 URL 문자열을 기관 개인키로 서명</td>
                <td className="mono">Ed25519 (RFC 8032) → 64B (512 bit)</td>
              </tr>
              <tr>
                <td><strong>2. 해밍 부호화</strong></td>
                <td>48b SECDED 헤더 + 해밍/SECDED 서명 + 블록 인터리빙</td>
                <td className="mono">H(31,26) / H(15,11) / H(7,4) / SECDED(8,4)</td>
              </tr>
              <tr>
                <td><strong>3. SDMQR 타원 변조</strong></td>
                <td>기능 패턴은 사각형 유지, 어두운 데이터 모듈만 ±45° 타원화</td>
                <td className="mono">a=0.54, b=0.25 · / (-45°)=0, \ (+45°)=1</td>
              </tr>
              <tr>
                <td><strong>4. 투시 보정 & 정밀 동기</strong></td>
                <td>4기준점 서브픽셀 정밀화 + 호모그래피 정면화 + BCH(15,5) 포맷 동기화</td>
                <td className="mono">Zero Bit-Slip Canonical Matrix Sync</td>
              </tr>
              <tr>
                <td><strong>5. 타원 방향 복조</strong></td>
                <td>각 어두운 데이터 칸의 무게중심 기준 2차 중심 모멘트 계산</td>
                <td className="mono">r = 2·μ₁₁ / (μ₂₀ + μ₀₂) ∈ [-1, +1]</td>
              </tr>
              <tr>
                <td><strong>6. 해밍 정정 & 진위 판정</strong></td>
                <td>비트 오류 자동 복원 → Ed25519 공개키 검증 → 4종 공격 분류</td>
                <td className="mono">AUTHENTIC / MISMATCH / UNTRUSTED_KEY</td>
              </tr>
            </tbody>
          </table>
        </div>
      </div>

      {/* Limitations & Future Work (from user's Significance section) */}
      <div className="card stack">
        <h2 className="card-title">
          <AlertCircle size={18} color="#d97706" /> 한계점 및 후속 과제 (보고서 결론/제언용)
        </h2>
        <ul className="role-list" style={{ marginTop: 0 }}>
          <li>
            <strong>근거리 촬영 제약:</strong> 일반 QR은 각 칸의 흑/백 밝기만 읽지만 SDMQR은 각 칸 내부의{' '}
            <em>기하학적 기울기</em>까지 분해해야 하므로, 모듈당 충분한 픽셀(권장 10px 이상, 약 12~25 cm 근거리 초점)과 적정 인쇄 크기(약 30~45 mm 이상)가 필요합니다.
          </li>
          <li>
            <strong>공개키 신뢰 체계(PKI) 필요성:</strong> 전자서명 자체는 수학적으로 위조를 차단하지만, 검증 앱이 “어떤 기관의 공개키를 공식 키로 믿을 것인가”를 배포·검증하는 인증서 체계(예: 도메인 기반 DNSSEC/HTTPS `.well-known` 공개키 조회 또는 공인 인증기관 PKI)가 별도로 결합되어야 실제 서비스에 배포할 수 있습니다.
          </li>
          <li>
            <strong>광학·인쇄 환경 민감도:</strong> 유광 코팅지의 강한 정반사나 저해상도 열전사 인쇄의 잉크 번짐에서는 타원 종횡비가 줄어들어 신뢰도가 떨어질 수 있으며, 후속 연구로 초해상도(SR) 복원이나 Reed-Solomon/LDPC 연판정 복호 확장이 가능합니다.
          </li>
        </ul>

        <div
          style={{
            display: 'flex',
            gap: 16,
            flexWrap: 'wrap',
            fontSize: '0.8rem',
            color: '#64748b',
            paddingTop: 6,
            borderTop: '1px solid #e2e8f0',
          }}
        >
          <span style={{ display: 'inline-flex', alignItems: 'center', gap: 5 }}>
            <BookOpen size={14} /> 참고 선행연구: SDMQR (Signed Dual-Modulated QR Code / Tilted-Module 2nd Channel)
          </span>
          <span style={{ display: 'inline-flex', alignItems: 'center', gap: 5 }}>
            <GitBranch size={14} /> 100% 브라우저 오프라인 연산 (서버 전송 없음 · Zero-Backend)
          </span>
        </div>
      </div>
    </div>
  );
};
