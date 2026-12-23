import React from 'react';

export const ReportGuideTab: React.FC = () => {
  return (
    <div className="stack">
      <section className="surface stack">
        <div>
          <h2 className="section-title">보고서용 2인 역할분담</h2>
          <p className="section-sub">
            문제 제기(큐싱 동기)와 선행연구 조사는 공동 수행하고, 구현·실험은 전처리/오류정정과 전자서명/타원 변복조로 나눕니다.
          </p>
        </div>

        <div className="role-grid">
          <div className="role-panel tone-a">
            <h3>팀원 A (친구) · 영상 전처리 · 해밍 오류정정</h3>
            <ul>
              <li>
                <strong>영상 전처리·투시 보정:</strong> 다중 해상도 노이즈 평활화, QR 4기준점 검출,
                호모그래피(Homography) 정면화 파이프라인 (<code className="mono">vision.ts</code>)
              </li>
              <li>
                <strong>해밍·SECDED 구현:</strong> Raw / (31,26) / (15,11) / (7,4) / SECDED(8,4)
                부호·복호기와 블록 인터리빙 설계 (<code className="mono">hamming.ts</code>)
              </li>
              <li>
                <strong>활동 4 비교 실험:</strong> 해밍코드별 서명 성공률, QR 크기, 권장 인쇄 크기(mm)
                정량 비교표 및 트레이드오프 분석
              </li>
            </ul>
          </div>

          <div className="role-panel tone-b">
            <h3>팀원 B (본인) · 전자서명 · SDMQR 타원 변복조 · 공격 검증</h3>
            <ul>
              <li>
                <strong>Ed25519 서명·헤더 설계:</strong> QR 공간에 맞춘 512비트 Ed25519 서명과
                48비트 SECDED 자체 헤더(모드·KeyID) 설계 (<code className="mono">crypto.ts</code>,{' '}
                <code className="mono">qrLayout.ts</code>)
              </li>
              <li>
                <strong>타원 변조·2차 모멘트 복조:</strong> ISO 기능 패턴 사각형 유지(일반 앱 호환),
                데이터 모듈 ±45° 타원화 및 <code>r = 2μ₁₁/(μ₂₀+μ₀₂)</code> 방향 판독 (
                <code className="mono">encoder.ts</code>, <code className="mono">renderer.ts</code>)
              </li>
              <li>
                <strong>활동 5 큐싱 검증·웹 통합:</strong> 4종 공격 QR + 일반 QR 대조 촬영 검증,
                A4 인쇄 시트 및 실시간 스마트폰 검증 웹앱 통합
              </li>
            </ul>
          </div>
        </div>
      </section>

      <section className="surface stack">
        <div>
          <h2 className="section-title">동작 파이프라인 요약</h2>
        </div>

        <div className="table-scroll">
          <table className="data-table">
            <thead>
              <tr>
                <th>단계</th>
                <th>역할</th>
                <th>핵심 기술</th>
              </tr>
            </thead>
            <tbody>
              <tr>
                <td><strong>1. 전자서명</strong></td>
                <td>URL을 기관 개인키로 서명</td>
                <td className="mono">Ed25519 (64B · 512 bit)</td>
              </tr>
              <tr>
                <td><strong>2. 해밍 부호화</strong></td>
                <td>48b 헤더 + 해밍/SECDED + 블록 인터리빙</td>
                <td className="mono">H(31,26) · H(15,11) · H(7,4) · SECDED(8,4)</td>
              </tr>
              <tr>
                <td><strong>3. 타원 변조</strong></td>
                <td>기능 패턴 사각형 유지, 데이터 칸만 ±45° 타원화</td>
                <td className="mono">a=0.54, b=0.25 · / (-45°)=0, \ (+45°)=1</td>
              </tr>
              <tr>
                <td><strong>4. 투시 보정</strong></td>
                <td>4기준점 서브픽셀 정밀화 → 정면화 → 포맷 동기화</td>
                <td className="mono">Homography + BCH(15,5) Zero Bit-Slip</td>
              </tr>
              <tr>
                <td><strong>5. 방향 복조</strong></td>
                <td>무게중심 기준 2차 중심 모멘트로 기울기 계산</td>
                <td className="mono">r = 2μ₁₁ / (μ₂₀ + μ₀₂)</td>
              </tr>
              <tr>
                <td><strong>6. 진위 판정</strong></td>
                <td>해밍 복원 → 공개키 검증 → 4종 공격 분류</td>
                <td className="mono">AUTHENTIC / MISMATCH / UNTRUSTED_KEY</td>
              </tr>
            </tbody>
          </table>
        </div>
      </section>

      <section className="surface stack-sm">
        <h2 className="section-title">한계점 및 후속 과제</h2>
        <div className="well stack-sm" style={{ fontSize: '0.85rem', color: '#2c3340' }}>
          <div>
            <strong>근거리 촬영 제약:</strong> 흑백 밝기뿐 아니라 모듈 내부의 기울기까지 분해해야 하므로
            12~25 cm 근접 초점과 약 30~45 mm 이상의 인쇄 크기가 필요합니다.
          </div>
          <div>
            <strong>공개키 신뢰 체계(PKI):</strong> 어떤 기관의 공개키를 신뢰할지 배포·검증하는
            체계(도메인 기반 공개키 조회, 공인 PKI 등)가 별도로 결합되어야 실서비스 적용이 가능합니다.
          </div>
          <div>
            <strong>광학 환경 민감도:</strong> 유광 정반사나 저해상도 열전사 인쇄의 잉크 번짐에 취약해
            추후 초해상도 복원이나 연판정 오류정정으로 확장할 수 있습니다.
          </div>
        </div>
      </section>
    </div>
  );
};
