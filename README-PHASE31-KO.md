# RuntimeSBOM Agent Phase 31 — Retention Evidence & NMT Trend Audit

이 패치는 **Phase30에서 수집한 실제 Tomcat 9·10 JVM 원본 메모리 증거를 재검증**합니다. Java Agent를 수정하지 않으며 생산 환경에 배포하지 않습니다.

## 선행 조건

1. Phase29 `review.json`의 `stagingReview` = `ELIGIBLE_FOR_HUMAN_REVIEW`와 `productionDeployment` = `HOLD`.
2. Phase30 NMT Hotfix가 적용된 워크플로가 **Tomcat 9와 10 모두 성공**하고 Phase30 검토 보고서가 생성되어야 합니다.
3. 동일한 SHA-256을 가진 공식 Agent가 두 승인 보고서와 두 Tomcat 리포트에 기록되어야 합니다.
4. 각 Tomcat 작업의 `retention.json`, `nmt-01.txt` ... `nmt-NN.txt`, `histogram-01.txt` ... `histogram-NN.txt`가 있어야 합니다.

> **현재 대화에서는 Phase30이 통과했다는 증거를 받지 않았습니다.** `NMT_METASPACE_UNAVAILABLE` 문제가 계속된다면 먼저 Phase30 NMT 패치를 적용하고 재실행하세요. Phase31에서 검사 기준을 낮춰 통과시키지 않습니다.

## 기능

- Phase29, Phase30 검토 결과의 상태와 Agent SHA-256 연계 검사
- 재배포 사이클 순서, 신규 ClassLoader 식별자 중복, HTTP 메서드 진입 기록 검증
- 각 사이클의 **원본** `VM.native_memory`와 `GC.class_histogram`을 파싱해 `retention.json`의 보고값과 대조
- JDK 11 `Class → Metadata` 및 JDK 17 `Metaspace` 형식 모두 지원(Phase30 파서 재사용)
- Metaspace **최종 증가량**, **중간 최고 증가량**, **선형 추세(KiB/cycle)** 산출
- 누락된 원본 파일, 실패한 이전 승인, 임계값 완화, 출처 불일치 시 무조건 `HOLD`
- GitHub Actions Run ID, 실행 성공 여부, 아티팩트 존재·만료 상태를 **다운로드 전** 검사
- 결과 `results/phase31/retention-audit.json`, `results/phase31/preflight.json` 출력

이 검사는 이전의 오류를 무시하거나 자동 배포를 실행하지 않습니다. `ELIGIBLE_FOR_HUMAN_REVIEW`는 **사람이 검토할 수 있음**을 뜻하며 운영 배포 승인과 다릅니다.

## GitHub Actions 실행

1. 패치를 기존 Git 저장소에 루트 기준으로 풀고 commit/push.
2. GitHub Actions에서 **Phase31 exact-agent retention evidence and NMT trend audit (manual, no deploy)** 실행.
3. `phase29_run_id`: 29단계에서 `phase29-staging-review-report`가 생성된 **성공한** 실행 ID.
4. `phase30_run_id`: 30단계에서 `phase30-classloader-review`, `phase30-tomcat9-retention`, `phase30-tomcat10-retention`이 생성된 **성공한** 실행 ID.
5. 결과 아티팩트 `phase31-retention-evidence-review`를 다운로드.

Phase30의 Run ID는 성공 실행 화면의 주소 `.../actions/runs/<번호>`에서 확인합니다. 기존 Phase26 Run ID를 `phase30_run_id`에 입력하면 안 됩니다.

## 로컬 수동 검증

원본 증거를 다음처럼 폴더에 둔 뒤 실행합니다.

```
results/phase31/in/phase29/review.json
results/phase31/in/phase30-review/review.json
results/phase31/in/tomcat9/retention.json
results/phase31/in/tomcat9/nmt-01.txt ...
results/phase31/in/tomcat9/histogram-01.txt ...
results/phase31/in/tomcat10/retention.json
results/phase31/in/tomcat10/nmt-01.txt ...
results/phase31/in/tomcat10/histogram-01.txt ...
```

```
python3 scripts/phase31-retention-audit.py \
  --phase29-review results/phase31/in/phase29/review.json \
  --phase30-review results/phase31/in/phase30-review/review.json \
  --tomcat9-dir results/phase31/in/tomcat9 \
  --tomcat10-dir results/phase31/in/tomcat10
```

단위 시험:

```
python3 -m unittest discover -s tests -p 'test_phase31*.py' -v
python3 -m unittest discover -s tests -p 'test_phase30*.py' -v
python3 -m unittest discover -s tests -p 'test_phase29*.py' -v
```

## 검증 범위와 제한

- Phase31은 새로운 WAS 실행을 하지 않고 **기존 Phase30 증거의 무결성·일관성 및 통계 추세**를 검증합니다.
- 원본 파일과 JSON의 SHA-256을 기록하지만 GitHub 아티팩트의 서명된 출처 증명은 아닙니다.
- Metaspace 추세는 JVM·업무 부하에 의존하며, 6~12회 재배포 시험만으로 메모리 누수의 부재가 증명되지는 않습니다.
- `GC.run` 성공 여부는 Phase30 JSON을 신뢰합니다. 원본 GC 명령 출력은 Phase30에 저장되지 않아 독립적으로 재검증하지 못합니다.
- JEUS·WebLogic·AIX 및 실제 운영 환경은 계속 별도 검증 대상입니다.
- 현재 제공하는 ZIP에는 재빌드한 Agent JAR이나 실행 완료된 Phase30 GitHub Artifacts가 포함되지 않습니다.

## 구현 및 로컬 검증 (2026-12-01)

- Phase31 단위 시험 **21개 통과**.
- Phase30 회귀 시험 **26개 통과**, Phase29 회귀 시험 **17개 통과**.
- JDK 21 실제 `jcmd VM.native_memory` 출력에서 Metaspace 수집·파싱 확인. (Tomcat 없이 실행한 독립 JVM)
- 구버전 전체 시험은 현재 압축 파일에 없는 Phase17 생성형 fixture 파일 및 Phase14 기존 승인 테스트 문제로 전부 통과하지 못했습니다. 별도 검증 필요.
- **GitHub Actions 실제 Phase31 실행 및 Tomcat 9/10 실서버 측정은 아직 수행되지 않았습니다.**
