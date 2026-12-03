# Phase36 — 실제 Tomcat 변경 이벤트 → 중앙 Syft 연동 검증

> **개발/진단 전용. 운영망 연결이나 자동 배포가 전혀 없습니다.** `productionDeployment=HOLD` 및 `qualificationVerdict=NOT_RUN`을 고정 유지합니다.

## 목적

Phase35의 신규 이벤트 기반 구조를 실제 로컬 Tomcat 9/JDK11, Tomcat 10/JDK17에서 검증합니다. Agent는 CycloneDX를 생성하지 않습니다. 중앙 Collector가 `ARTIFACT_DISCOVERED`, `METHOD_ACTIVITY`를 저장한 뒤, 서버에 **검증된 실제** `commons-lang3` JAR가 등록되면 Syft가 해당 SHA-256을 최초 1회 스캔합니다. 메서드 실행 증가나 동일 파일의 WAR 재배포는 Syft 재실행을 유발하지 않아야 합니다.

## 패치 적용 (Windows PowerShell)

**필수:** Phase35 Agent/Collector 패치와 Windows Syft Mock Hotfix가 먼저 Git 저장소에 반영되어 있어야 합니다.

```powershell
cd D:\roykim\Documents\TestProject\RuntimeSBOM-Agent-Git
git status
# Phase35 작업 브랜치로부터 새 기능 브랜치 생성 권장
git switch -c feature/phase36-live-event-syft
Expand-Archive -LiteralPath "$HOME\Downloads\RuntimeSBOM-Phase36-Live-WAS-Syft-Patch.zip" -DestinationPath . -Force
py -3 -m unittest discover -s tests -p "test_phase36_contract.py" -v
py -3 -m unittest discover -s collector/tests -p "test_phase35_events.py" -v
py -3 scripts/phase35-java-smoke.py
mvn -B -ntp -DskipTests package
git diff --check
git status
git add .github/workflows/phase36-live-event-syft.yml scripts/phase36-live-was.py scripts/phase36-review.py tests/test_phase36_contract.py README-PHASE36-KO.md
git commit -m "Add Phase36 real Tomcat event-to-Syft isolation gate"
git push -u origin feature/phase36-live-event-syft
```

> 이미 `feature/phase36-live-event-syft` 브랜치가 있다면 `git switch`로 이동하고 다시 브랜치를 만들지 마십시오. GitHub Actions는 **푸시된 해당 브랜치**에서 실행하십시오.

## 실행 (GitHub Actions)

**기능 브랜치에 `git push`하면 새 Phase36 파일 경로를 감지하여 CI가 자동 실행됩니다.** `workflow_dispatch` 수동 실행은 워크플로 파일이 기본 브랜치(일반적으로 `main`)에 존재한 뒤 사용 가능합니다. 따라서 기본 브랜치 병합 전에는 Push 실행 결과를 먼저 확인하십시오.

GitHub 저장소의 **Actions → Phase36 real Tomcat event-to-Syft security integration (manual, no deploy)**에서 작업을 확인하십시오.

워크플로는 다음 세 작업을 수행합니다.

1. `Build one immutable Phase35 candidate Agent`: 공식 ASM 의존성을 사용해 **Agent를 단 한 번 빌드**하고 SHA-256을 기록
2. `tomcat9 on JDK 11`: 같은 Agent 파일을 내려받아 해시를 검증하고 `javax.servlet` WAR와 Tomcat 9에서 테스트
3. `tomcat10 on JDK 17`: **동일한 Agent 바이너리**를 내려받아 해시를 검증하고 `jakarta.servlet` WAR와 Tomcat 10에서 테스트
4. `Phase36 fail-closed diagnostic gate`: 두 WAS의 결과 JSON과 Agent SHA-256, 보안·캐시·재배포 증거를 검증. 테스트 통과 시 `diagnosticVerdict=PASS`; 운영 배포는 언제나 `HOLD`

## 실행 단계 및 실제 검사

1. 격리된 새 CATALINA_BASE 생성, HTTP 커넥터는 **127.0.0.1**에만 바인딩, JVM Heap `-Xms256m -Xmx256m`, G1GC
2. Phase35 Agent(`pipeline=events`, `eventFlushSeconds=1`) 기동. 이 시간은 **변경 이벤트 플러시 검사 주기**이며 SBOM 생성 주기가 아닙니다. `interval=1`을 의도적으로 제공해도 Agent-side SBOM이 생성되지 않는지 확인
3. 초기 Collector는 시작하지 않음. HTTP 테스트에서 `StringUtils.reverse`를 호출한 후 Agent 디스크 영속 큐 생성 확인
4. 약 4초 장애 이후 Collector를 시작, 큐에서 `ARTIFACT_DISCOVERED`와 `METHOD_ACTIVITY` 도착 확인
5. Agent가 보고한 `commons-lang3` SHA-256을 검증된 WAR 내부의 실제 JAR SHA-256과 대조
6. 해당 JAR를 서버 CAS에 *운영자 등록과 동일한 검증 경로*로 등록, Syft로 진짜 CycloneDX 생성. PURL `pkg:maven/org.apache.commons/commons-lang3@3.14.0` 확인
7. 동일 SHA-256 재스캔 금지, 메서드 실행 횟수 증가 시에도 재스캔 금지
8. 인증 없는 요청, 잘못된 Bearer 토큰, 다른 테넌트 자산/SBOM 조회, 잘못된 아티팩트 SHA-256 등록 거부 확인
9. WAR를 삭제·재배포하여 새로운 클래스 로더 출처가 보고되는지 확인; 아티팩트 SHA-256이 동일하면 Syft 재스캔 금지
10. 테스트 종료 시 오직 CI 안에서 직접 시작한 Tomcat·Collector만 종료; 오류/해시/리뷰를 아티팩트로 업로드

## 결과 아티팩트

| 이름 | 주요 내용 |
|---|---|
| `phase36-tomcat9-live` | `review.json`, Tomcat 로그, HTTP/WAR 빌드 증거, 서버 측 Syft CycloneDX, SQLite 이벤트 원장 |
| `phase36-tomcat10-live` | 동일한 Tomcat 10 / JDK 17 증거 |
| `phase36-live-security-review` | 두 WAS 최종 `diagnosticVerdict`, 실패 코드, SHA-256 |

최종 리뷰가 `HOLD`라면 `phase36-live-security-review/review.json`의 `failures`와 해당 Tomcat의 `review.json`/`tomcat.log`를 먼저 확인하십시오. **승인 검증기를 약화시키지 마십시오.**

## 범위와 한계

- **실제로 검증하는 것:** 테스트용 단일 JVM·WAR의 이벤트 관측, 짧은 Collector 장애 시 영속 큐, 실제 Syft 스캔, 중복/재배포 시 캐시 재사용, 로컬 Bearer 토큰·테넌트 격리, 해시 불일치 거부.
- **아직 검증하지 않는 것:** 30분 Collector 장애 후 재전송, 50·200 RPS CPU/TPS/P95/RSS SLO, 공격자 모델 기반 침투시험, mTLS/토큰 교체/권한 위임, 운영 인프라 HA, 부하 상태의 지속적인 장시간 WAR 교체, 완전한 배포 단위 통합 SBOM, 아티팩트 취약점 검출 정확도.
- **공급망 검증 참고:** Syft는 공식 액션을 사용하되 이 워크플로에는 버전 고정·자체 실행파일 검증을 아직 추가하지 않았습니다. 운영 검증 전에 Syft 버전/SHA-256을 고정하십시오.
- **테스트용 Tomcat:** `9.0.107`, `10.1.43`을 SHA-512 검사 후 Apache Archive에서 내려받습니다. **보안 패치 수준을 검증한 운영 권장 버전이라는 의미가 아니며 외부에 노출하지 않습니다.**
- **Agent 모델:** phase35 새 Agent 바이너리에서 검증되며 과거 Phase26 rc16 빌드 SHA나 Phase34의 성능 PASS를 계승하지 않습니다.
- **메서드 호출 핫패스/보안:** 배포 파일 자체는 Agent로부터 자동 업로드되지 않습니다. CI의 승인된 WAR에 포함된 JAR만 등록합니다. Agent/Collector가 보고한 파일 경로를 Syft의 입력으로 사용하지 않습니다.

## 로컬 검사 결과와 실제 실행 결과의 구분

본 패치 개발 시 수행한 검사는 **Python 계약 테스트와 기존 Collector 회귀 및 Java 8 smoke**입니다. 실제 GitHub의 Tomcat 9·10 + Syft 워크플로를 이 환경에서 대신 실행한 것은 아니므로 CI가 PASS하기 전에는 `Phase36 PASSED`라고 판단하면 안 됩니다.
