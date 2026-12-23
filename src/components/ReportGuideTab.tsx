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
                <strong>활동 4 비교 실험:</strong> 실제 출력물 촬영 기록(인쇄 크기 mm · 촬영 거리 cm ·
                정답 대조 실측 BER)과 단일 촬영 6종 재현 비교표 작성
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
                <strong>타원 변조·2차 모멘트 복조:</strong> ISO 기능 패턴 사각형 유지(표준 QR 구조 보존),
                데이터 모듈 ±45° 타원화 및 <code>r = 2μ₁₁/(μ₂₀+μ₀₂)</code> 방향 판독 (
                <code className="mono">encoder.ts</code>, <code className="mono">renderer.ts</code>)
              </li>
              <li>
                <strong>활동 5 큐싱 검증·웹 통합:</strong> 4종 공격 QR + 일반 QR 대조 촬영 검증,
                기본 카메라 앱 호환 실측 및 검증 웹앱 통합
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
                <td>URL을 기관 개인키로 서명 (위조 시 부호화 전 64B 변조)</td>
                <td className="mono">Ed25519 (64B · 512 bit)</td>
              </tr>
              <tr>
                <td><strong>2. 해밍 부호화</strong></td>
                <td>48b 헤더 + 해밍/SECDED + 블록 인터리빙</td>
                <td className="mono">H(31,26) · H(15,11) · H(7,4) · SECDED(8,4)</td>
              </tr>
              <tr>
                <td><strong>3. 타원 변조</strong></td>
                <td>ISO 기능 패턴 사각형 유지, 데이터 칸만 ±45° 타원화</td>
                <td className="mono">a=0.54, b=0.25 · / (-45°)=0, \ (+45°)=1</td>
              </tr>
              <tr>
                <td><strong>4. 투시 보정</strong></td>
                <td>4기준점 서브픽셀 정밀화 → 정면화 → 포맷 동기화</td>
                <td className="mono">Homography + BCH(15,5)</td>
              </tr>
              <tr>
                <td><strong>5. 방향 복조</strong></td>
                <td>무게중심 기준 2차 중심 모멘트로 기울기 계산</td>
                <td className="mono">r = 2μ₁₁ / (μ₂₀ + μ₀₂)</td>
              </tr>
              <tr>
                <td><strong>6. 진위 판정</strong></td>
                <td>해밍 복원 → 공개키 검증 (실패 시 위조·판독 오류 가능성 병기)</td>
                <td className="mono">AUTHENTIC / VERIFY FAILED / UNTRUSTED KEY</td>
              </tr>
            </tbody>
          </table>
        </div>
      </section>

      <section className="surface stack-sm">
        <h2 className="section-title">보고서 작성 시 유의점 · 한계 및 후속 과제</h2>
        <div className="well stack-sm" style={{ fontSize: '0.85rem', color: '#2c3340' }}>
          <div>
            <strong>실측 데이터 우선 원칙:</strong> 실험 탭의 광학 시뮬레이션은 참고용이며, 보고서의 핵심
            성공률·인쇄 크기(mm)·촬영 거리(cm)·기본 카메라 앱 호환 여부는 실제 스마트폰으로 촬영해
            측정한 기록표 데이터를 사용하세요.
          </div>
          <div>
            <strong>정답 대조 원시 오류(BER) 활용:</strong> 디코더가 보고하는 보정 건수는 2비트 이상 오류의
            오정정이나 반복 불일치를 포함하므로, 실제 촬영 품질 평가는 검증 탭의 ‘정답 대조 실제 원시 비트
            오류’ 값을 사용하세요.
          </div>
          <div>
            <strong>근거리 촬영 제약:</strong> 흑백 밝기뿐 아니라 모듈 내부의 기울기까지 분해해야 하므로
            일반 QR보다 가까운 촬영 거리와 큰 인쇄 크기가 필요합니다.
          </div>
          <div>
            <strong>공개키 신뢰 체계(PKI) 필요성:</strong> 어떤 기관의 공개키를 공식 키로 신뢰할지
            배포·검증하는 체계(도메인 기반 공개키 조회, 공인 PKI 등)가 별도로 결합되어야 실제 서비스에
            적용할 수 있습니다.
          </div>
        </div>
      </section>
    </div>
  );
};
