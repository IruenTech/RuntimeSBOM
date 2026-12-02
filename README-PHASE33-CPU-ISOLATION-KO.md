# Phase33 CPU 원인 분리(A/B) 진단 패치

이 패치는 CPU 성능의 승인 기준(≤2x), 증거 검증, 운영 배포 `HOLD`를 변경하지 않습니다.

## 배경
기존 20 RPS / 15초 smoke 실행은 두 Tomcat 환경에서 CPU/요청이 기준 대비 3.23x / 4.71x로 초과했습니다. loaded-only와 asm-traced의 CPU 증가가 비슷합니다. 기존 `phase33-was-performance.py`는 SBOM 생성 간격 `interval=1`초로 고정되어 있습니다.

## 적용
1. ZIP을 Git 저장소 루트에 풀어 기존 3개 파일을 덮어씁니다.
2. `python -m unittest discover -s tests -p "test_phase33_sbom_interval.py" -v`로 진단 패치 테스트를 실행합니다.
3. 소스 diff를 검토한 후 Git에 커밋/푸시합니다.

## A/B 실험
성공했던 Phase26 Run ID, Phase32 Run ID를 사용하여 **두 번의 새로운 Phase33 `smoke` 실행**을 만듭니다.

- A: `profile=smoke`, `sbom_interval_seconds=1`
- B: `profile=smoke`, `sbom_interval_seconds=30`

두 실행 모두 `SMOKE_ONLY_NOT_QUALIFICATION`을 반환하여 최종 Review job은 빨간색일 수 있습니다. 이는 의도된 승인 차단이며 성능 원인 분석 실패를 뜻하지 않습니다. 아티팩트 `phase33-enterprise-review` 안 `review.json`에서 CPU/요청, `cpu-triage.json`에서 loaded-only/asm-traced 비율을 비교합니다. 각 워크플로에서 새 JVM을 시작하므로 실험 순서를 바꿔 최소 2회 반복 측정하는 것을 권장합니다.

## 주의
- interval=30을 사용하면 **SBOM 스냅샷의 신선도는 최대 약 30초로 감소**합니다. 종료 훅이 정상 실행돼야 마지막 스냅샷이 기록됩니다.
- 30초 간격에서 검증 기능이 실패하면 증거를 무시하거나 `HOLD`를 해제하지 않습니다.
- 공유 GitHub Runner에서 15초 smoke 수치는 진단용입니다. 실제 승인 전 충분한 워밍업과 반복 검증을 수행해야 합니다.
- 기존 `phase33-enterprise-review`에 기록된 CPU 초과 사실은 이 패치로 사라지지 않습니다.
