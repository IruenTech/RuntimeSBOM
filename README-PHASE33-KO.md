# RuntimeSBOM Agent Phase 33 — Enterprise Performance & Reliability Qualification

작성일: 2026-12-02. **기존 Java Agent 및 Maven 설정을 수정하지 않는 CI/검증 패치**입니다. 운영 자동 배포 작업은 없습니다.

## 선행 조건 — Phase26 / Phase32 동일 바이너리

- Phase26 성공 실행 `45917978264`에서 `phase26-official-exact-binary` 아티팩트를 사용할 수 있어야 합니다.
- 이 공식 JAR의 SHA-256은 **`f3bf7b98591e5838cbe52f70ef97e5b8184d021ba1297b1d35b4789067a466ed`**이어야 합니다. 단, 실제 CI에서는 해시를 하드코딩하지 않고 **다운로드한 JAR + Maven build.json + binary-audit.json**을 대조해 검증합니다.
- Phase32 `60분/30회` 성공 실행의 `phase32-stability-review` 아티팩트에 `ELIGIBLE_FOR_HUMAN_REVIEW`, 두 Tomcat 모두 30회 이상 검증과 HTTP 오류 0건, 동일한 공식 Agent SHA-256이 있어야 합니다.
- **`phase32_run_id`는 해당 60분/30회 Phase32 성공 실행의 GitHub Actions URL 마지막 숫자**입니다. Phase31 Run ID나 Phase29 Run ID가 아닙니다.

## 구현 내용

1. `phase33-run-preflight.py`: 실제 Phase26/32 실행의 워크플로 이름·성공 여부·저장소·아티팩트 존재/만료 상태 검사. 오류 시 상세 JSON 및 `HOLD`.
2. `phase33-http-load.py`: 127.0.0.1 전용, **고정 도착률(open-loop)** HTTP 부하 생성(최대 500 RPS). 목표 부하 미달/클라이언트 미제출 요청은 기록. 요청 지연 P50/P95/P99·성공/오류·실제 TPS 측정.
3. `phase33-was-performance.py`: Tomcat9(JDK11)/Tomcat10(JDK17)의 **별도 JVM**에서 `baseline`(Agent 없음), `loaded-only`(클래스 로딩 관측), `asm-traced`(메서드 진입 계측) 3조건 비교. 동일 WAR, WAR 내 `commons-lang3` SHA와 PURL 검증. NMT Metaspace, `jstat -gc` Heap/GC, `/proc` CPU/RSS 함께 수집하며 원본 해시 저장.
4. `phase33-collector-outage.py`: **기존 Phase29 공식 Agent 기반 Collector 복구 시험**을 재사용. 4개의 오프라인 JVM이 남긴 SBOM을 재전송하고 Collector 재시작 및 동일 delivery-ID 재전송의 멱등성을 검사. 실제 경과시간 검증(스테이징 localhost 참조 Collector 한정).
5. `phase33-review-gate.py`: 수치·원본 파일 SHA·정확한 출처/바이너리·상위 job 성공 여부를 확인하는 독립 게이트. 모든 조건을 만족한 `qualification`/`extended`만 `ELIGIBLE_FOR_HUMAN_REVIEW`. `productionDeployment`는 항상 `HOLD`.
6. `phase33-verify-source.py`: Phase32 60분/30회 결과와 공식 JAR SHA를 대조해 사전 중단.
7. `.github/workflows/phase33-enterprise-qualification.yml`: **수동 실행 전용** Github Actions, 메인/수집/Review job, 실패 시에도 원본 아티팩트 보존.

## 프로필 (각 Tomcat 별)

| 프로필 | 부하 단계 | 측정 시간(단계별) | 모드별 반복 | Collector 오프라인 | CI 최종 판정 |
|---|---|---|---|---|---|
| `smoke` | 20 RPS | 15초 | 1회 | 2초 | 진단 전용, 최종 **HOLD** |
| `qualification` | 50·200 RPS | 60초 | 2회 | 30분 | 기준 통과 시 사람의 검토 대상 |
| `extended` | 50·200·500 RPS | 120초 | 2회 | 60분 | 기준 통과 시 사람의 검토 대상 |

모드별 독립 JVM에서 각 부하 수준을 순차적으로 시험합니다. 각 JVM에는 별도의 워밍업을 적용합니다. Jenkins, JEUS, WebLogic, AIX 및 실제 운영 트래픽을 재현하지는 않습니다.

## 33단계 임시 승인 기준

- HTTP 오류 0건, 부하 발생기 요청 제출률 95% 이상, 실제 처리량이 목표 RPS의 90% 이상
- `ASM` 대비 `baseline`의 TPS 감소 **15% 이내**
- P95 증가 **max(5ms, baseline P95의 25%) 이내**
- JVM CPU 시간/성공 요청 증가 **2배 이내**, ASM RSS 종료값이 baseline 대비 **64 MiB 이내**
- 공식 Agent SHA, PURL·라이브러리 SHA·`METHOD_EXECUTED`, `loaded-only` 실행 계측 0건
- NMT/Jstat 원본 파일 유효, Collector 장애 복구·중복 방지 확인, 두 Tomcat 작업 및 Collector 작업 성공

이 기준들은 **초기 스테이징 평가 기준**이며 산업계 공인 SLO나 사업장 운영 보증은 아닙니다. `smoke` 프로필은 정상적으로 작동하더라도 최종 `review` 작업이 의도적으로 `HOLD`/exit 1을 반환합니다.

## Windows PowerShell — 패치 적용

패치 ZIP은 저장소 루트의 상대 경로를 그대로 담고 있습니다. 기존 파일을 덮어쓰지 않는 **추가 파일 중심 패치**입니다.

```powershell
cd D:\roykim\Documents\TestProject\RuntimeSBOM-Agent-Git

git status
Expand-Archive -LiteralPath "$HOME\Downloads\RuntimeSBOM-Phase33-Enterprise-Qualification-Patch.zip" -DestinationPath . -Force
python -m unittest discover -s tests -p "test_phase33_qualification.py" -v

git status
git add .github/workflows/phase33-enterprise-qualification.yml scripts/phase33-*.py tests/test_phase33_qualification.py README-PHASE33-KO.md PHASE33-LOCAL-VALIDATION.json
git commit -m "Add Phase33 enterprise performance and reliability qualification"
git push origin main
```

**주의:** 이전 패치를 아직 반영하지 않았다면 Phase29·30·31·32 파일이 존재하는지 확인하세요. 이 33단계 패치는 이전 단계의 모든 파일을 다시 포함하는 전체 프로젝트 ZIP이 아닙니다.

## GitHub Actions 실행 순서

1. GitHub의 `Actions` 탭 → **Phase33 official ASM Tomcat performance and Collector qualification (manual, no deploy)** → **Run workflow**.
2. `phase26_run_id`: `45917978264` (Phase32 검증 보고서와 같은 SHA를 가진 기존 성공 실행).
3. `phase32_run_id`: **60분/30회 시험에 성공한 Phase32 실행의 주소 끝 숫자**.
4. `profile`: 먼저 `smoke`를 실행해 도구 동작과 아티팩트 생성 확인. `smoke`는 성공적인 진단이어도 승인 게이트는 `HOLD`.
5. 실제 적합성 검증은 `qualification`으로 **새 Run workflow 실행**. 필요하면 `extended`로 확장합니다.

## 업로드할 Artifacts

- `phase33-tomcat9-performance` — baseline/loaded-only/asm-traced별 성능·NMT/Jstat·SBOM·서버 로그
- `phase33-tomcat10-performance` — 동일
- `phase33-collector-reliability` — 오프라인/복구/재전송 보고서
- `phase33-enterprise-review` — 비교 결과, 차단 사유, 최종 스테이징 검토 판정

일부 작업이 실패하더라도 생성된 아티팩트만큼은 `always()`로 보존하도록 설정되어 있습니다. 초기 오류는 `review.json`, `performance.json`, `reliability.json`에서 확인하세요.

## 검증 경계

- 로컬 실행으로 검증된 것: Phase33 신규 단위 테스트 18개, 이전 Phase29~32 회귀 테스트 80개, Java 21 독립 HTTP/JVM의 NMT·Jstat CPU/RSS 확인.
- **아직 수행하지 않은 것:** 새로운 Phase33 CI에서 실제 Tomcat 9·10의 3모드 부하, 30분 Collector 장애, JEUS/WebLogic/AIX, 운영 환경 부하/배포.
- 평균·분위수는 공유 GitHub Runner에서 흔들릴 수 있으므로, 운영 SLO 확정 전에 전용 스테이징 자원과 실제 대표 트래픽을 사용해 반복 측정해야 합니다.
- GitHub Actions 아티팩트 보존 기간을 초과하면 실행 ID가 맞더라도 재사용할 수 없습니다.
