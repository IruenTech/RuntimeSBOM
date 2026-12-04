# RuntimeSBOM Phase35 — Event-Driven Agent + Server-side Syft (개발/진단 전용)

## 목표 및 구현된 범위

**Agent는 CycloneDX/SBOM을 생성하지 않습니다(Phase35 기본 `pipeline=events`).** 기존 클래스 로딩/선택적 ASM 메서드 진입 관측 결과를 변경 이벤트로 적재합니다. Collector는 이벤트의 tenant/asset 격리, 누적 카운터, 재전송 멱등성 및 아티팩트 해시를 관리합니다. Syft는 중앙 서버의 승인된 Content-Addressed Store(CAS)에 있는 실제 JAR/WAR/EAR 파일을 입력받아 새 SHA-256에 대해 딱 한 번 CycloneDX JSON을 생성합니다. Method Activity만 변경되면 SBOM 생성은 수행하지 않습니다.

아키텍처:
```
JVM/Tomcat (Java 8+)
  RuntimeSbomAgent: 클래스 로딩, 소스·ClassLoader·SHA256, METHOD_ACTIVITY
  RuntimeEventReporter: 5초 간격 변경사항만 확인(5초마다 SBOM 생성 아님)
  DurableDeliveryQueue: 재시도, 원자적 큐, CollectorClient HTTPS/Bearer
        |
        v POST /api/v1/runtime/events
Collector: SQLite runtime ledger / SHA256 reference / idempotent delivery
        |                                  ^
        |                            승인된 운영자 파일 등록
        v                                  |
Syft Worker --watch(새 SHA만 스캔) --> CAS artifacts/sha256/<prefix>/<sha>.<jar|war|ear>
        |
        v
Syft CycloneDX document by SHA256 + separately stored runtime evidence
```

**주의:** Phase35는 완성된 배포별 통합 SBOM, Agent 언로드/프로세스 종료 감지, 운영 배포 승인, 자동 아티팩트 반출을 제공하지 않는 **MVP 통합검증 단계**입니다. Syft 산출물은 *개별 SHA-256 아티팩트별* CycloneDX이고, 이벤트 원장은 별도입니다. 배포 파이프라인/운영자 등록은 `DEPLOYED_ONLY` 증거로 분리되어 Agent 증거와 혼동하지 않습니다. 여러 JAR을 하나의 배포 SBOM으로 조합하는 것은 후속 단계입니다.

## 적용 순서 (Windows PowerShell)

기존 Git 저장소를 먼저 커밋/백업하십시오. Phase34 파일과 기존 2026-xx 공식 rc16 Agent JAR은 수정하지 않고 **소스 브랜치에만 패치**합니다.

```powershell
cd D:\roykim\Documents\TestProject\RuntimeSBOM-Agent-Git
git status
# 브랜치 권장
git switch -c feature/phase35-event-driven-syft

Expand-Archive -LiteralPath "$HOME\Downloads\RuntimeSBOM-Phase35-Event-Driven-Syft-Patch.zip" -DestinationPath . -Force

py -3 scripts/phase35-apply-agent.py --check
py -3 scripts/phase35-apply-collector.py --check
py -3 scripts/phase35-apply-transport.py --check
py -3 scripts/phase35-apply-version.py --check

py -3 scripts/phase35-apply-agent.py
py -3 scripts/phase35-apply-collector.py
py -3 scripts/phase35-apply-transport.py
py -3 scripts/phase35-apply-version.py

py -3 -m unittest discover -s collector/tests -p 'test_phase35_events.py' -v
py -3 -m unittest discover -s tests -p 'test_phase35_patchers.py' -v
py -3 scripts/phase35-java-smoke.py
mvn -B -ntp -DskipTests package

git diff --check
git diff --stat
# 변경 검토 후 필요한 파일만 명시적으로 스테이징: .phase34.bak를 커밋하지 마세요.
git add pom.xml src/main/java/com/iruen/runtimesbom/RuntimeSbomAgent.java src/main/java/com/iruen/runtimesbom/RuntimeEventReporter.java src/main/java/com/iruen/runtimesbom/CollectorClient.java collector/server.py collector/phase35_events.py collector/phase35_register_artifact.py collector/phase35_syft_worker.py collector/tests/test_phase35_events.py scripts/phase35-apply-agent.py scripts/phase35-apply-collector.py scripts/phase35-apply-transport.py scripts/phase35-apply-version.py scripts/phase35-java-smoke.py scripts/phase35-real-syft-smoke.py tests/test_phase35_patchers.py .github/workflows/phase35-event-driven-syft.yml README-PHASE35-KO.md SHA256SUMS-PHASE35.txt

git commit -m "Phase35 event-only agent and server-side Syft pipeline"
git push -u origin feature/phase35-event-driven-syft
```

새 버전은 `1.0.0-phase35-SNAPSHOT`으로 구분했습니다. 기존 공식 `rc16` 승인 해시나 인증 결과를 새로운 빌드에 적용하면 안 됩니다. 기존 Phase26~34의 이전 실험용 실행기들은 **이전 공식 rc16 바이너리**를 계속 사용하거나, 새 소스를 사용해야 할 경우 명시적으로 `pipeline=legacy` 옵션을 지정해야 합니다. 오래된 실험을 Phase35 이벤트 모드에 그대로 적용해 비교하지 마세요.

## Agent 실행 파라미터

```text
-javaagent:/opt/runtime-sbom-agent-phase35.jar=pipeline=events,collectorUrl=https://collector.example.org/api/v1/runtime/events,assetId=was-01,deploymentId=build-20261203,eventFlushSeconds=5,queueDir=/var/lib/runtimesbom/events,tracePackages=org.apache.commons.lang3
```

- `pipeline=events`(기본): CycloneDX `write()` 및 주기적 SBOM 작성/전송을 수행하지 않습니다. `interval=30` 옵션은 **무시**됩니다.
- `eventFlushSeconds=5`: 5초마다 변경 감지/전송 **검사**를 수행합니다. 이벤트가 없으면 파일을 생성하거나 Syft를 실행하지 않습니다.
- `queueDrainInterval`은 전송 재시도용 별도 타이머입니다. 메서드 호출 핫패스에서는 파일 I/O 및 네트워크 요청을 하지 않습니다.
- `pipeline=legacy`: 과거 CycloneDX 작성 경로를 명시적으로 사용할 때만 사용합니다. 새 아키텍처 운영 경로로 사용하지 마세요.
- Agent와 Collector의 `RUNTIMESBOM_TOKEN`은 동일한 충분히 긴 Bearer 토큰으로 설정합니다. 외부 주소에는 HTTPS를 사용하고, Collector는 TLS 종단 및 접근제어 뒤에 배치합니다.
- `assetId`는 **JVM 인스턴스별로 유일**하게 지정하는 것을 권장합니다. `deploymentId`는 배포 때 갱신하십시오.
- JAR 경로나 로더 ID 및 메서드 시그니처도 보안 민감 정보일 수 있으므로 보관/접근 권한 정책이 필요합니다.

## 서버 실행 (예: Windows 개발 PC 또는 Linux 서버)

```powershell
$env:RUNTIMESBOM_TOKEN = "local-test-token-change-me-very-long"
$env:RUNTIMESBOM_TENANT = "local"
py -3 collector/server.py --host 127.0.0.1 --port 8765 --storage collected
```

개발 전용 로컬 Agent 전송 URL:
`http://127.0.0.1:8765/api/v1/runtime/events`

Syft는 중앙 서버의 PATH에 설치되어 있어야 합니다. Windows에서는 공식 문서의 `winget install Anchore.Syft`도 사용할 수 있습니다. (`syft version`으로 확인)

### 서버가 실제 아티팩트를 확보해야 합니다

Agent가 보내는 파일 경로/해시/PURL 정보만으로 Syft가 원격 JVM의 파일을 스캔할 수는 없습니다. **파일 자동 반출은 구현하지 않았습니다.** 운영자가 승인된 배포 산출물 또는 사내 저장소에서 취득한 정확한 JAR/WAR를 서버에 등록해야 합니다:

```powershell
py -3 collector/phase35_register_artifact.py --storage collected --file "C:\path\foo.jar" --expected-sha256 <Agent가_전송한_소문자_SHA256>
# Spring Boot 내부 JAR을 원본 아카이브에서 안전하게 추출·검증하며 등록
py -3 collector/phase35_register_artifact.py --storage collected --archive "C:\path\application.jar" --entry "BOOT-INF/lib/foo.jar" --expected-sha256 <inner_jar_SHA256>
# 배포 산출물로 서버가 직접 관측한 구성요소 등록(Agent가 클래스를 로딩하지 않아도 Syft 스캔)
py -3 collector/phase35_register_artifact.py --storage collected --file "C:\path\application.war" --tenant local --asset-id was-01 --deployment-id build-20261203
```

실제 Syft Worker:
```powershell
# 한 번 실행
py -3 collector/phase35_syft_worker.py --storage collected --syft syft
# 변경된 SHA의 아티팩트만 스캔하는 상주 워커
py -3 collector/phase35_syft_worker.py --storage collected --syft syft --watch --poll-seconds 10
```

워커가 주기적으로 DB를 확인하더라도 **SBOM을 10초마다 재생성하지 않습니다.** 새로운 SHA-256이 관측되고 해당 파일이 등록된 경우에만 Syft를 실행합니다. 아티팩트가 없는 경우 `PENDING_ARTIFACT`, 해시가 없는 경우 `PENDING_HASH`가 반환됩니다. 배포 파일만 있고 아직 로딩이 확인되지 않은 경우 `DEPLOYED_ONLY`로 표시합니다. 서버 CAS 파일명에 `.jar`/`.war`/`.ear` 확장자를 유지해 Syft Java 아카이브 카탈로거가 확실하게 인식하도록 합니다.

참고 공식 Syft CLI:
`syft scan file:/srv/artifacts/foo.jar -o cyclonedx-json=/srv/sbom/foo.cdx.json`

### HTTP 조회 API

| 메서드 | URL | 내용 |
|---|---|---|
| POST | `/api/v1/runtime/events` | Agent 변경 이벤트, 전송 ID 멱등 처리 |
| GET | `/api/v1/runtime/assets?asset=was-01` | 출처별 해시·SBOM 준비 상태 |
| GET | `/api/v1/runtime/evidence?asset=was-01` | 메서드 누적 실행 증거(샘플링 가능) |
| GET | `/api/v1/runtime/sbom?asset=was-01&sha256=<64hex>` | 해당 테넌트/자산이 참조한 실제 Syft CycloneDX |

Bearer 토큰이 필요하며, 승인받지 않은 아티팩트를 임의의 로컬 경로나 원격 URL로 조회·스캔하는 API는 없습니다.

## GitHub Actions 검증

워크플로 `Phase35 event-driven Agent and server-side Syft (validation, no deploy)`를 실행하십시오.
- `phase35-java-python-validation`: Python 이벤트/기존 Collector 회귀, Java 8 호환 및 **공식 ASM Maven 의존성으로 새 Agent 빌드**
- `phase35-real-syft-validation`: Anchore 공식 `download-syft` 액션을 이용한 **실제 Syft** JAR 스캔·캐시 재사용·실행 이벤트 무재스캔 검증

두 결과는 `diagnostic-only`입니다. `productionDeployment=HOLD`; 공식 Agent 승인 SHA-256, Java 8/11/17 WAS 실제 통합 시험, 기존 Phase33 TPS/CPU/RSS/P95, 30분 Collector 장애 대응 재검증은 별도 필요합니다.

## Phase35 이후 반드시 필요한 작업

1. Tomcat 9(JDK11), Tomcat 10(JDK17), Spring Boot 2/3, Java 8 실제 WAS에서 이벤트 경로를 End-to-End 검증
2. Syft 서버 아티팩트 유입 경로의 허용 목록/배포 파이프라인 연동 및 대용량·중첩 ZIP 보안 제한
3. 클래스 로더 언로드/배포 종료 이벤트와 배포 단위 최신 자산 구성 상태 구현(현재는 `instanceId`별 관측 이력)
4. 최신 1개 배포를 대표하는 **통합 CycloneDX SBOM** 작성과 원본 Syft 산출물별 참조/관계 검증
5. SQLite 동시성/보존 정책, Syft 버전 고정과 공급망 검증, 테넌트 인증 강화, 서비스 간 mTLS
6. 64MiB RSS 및 CPU/요청 2배 등의 **기존 승인 기준을 유지한** Qualification 재검증

## 검증 범위와 한계

- 로컬 실행 검증: Python 새 기능 테스트, 기존 Collector 회귀, Java 8 컴파일/전송 큐 동작 검증(AsmTransformer stub **테스트 전용**) 수행.
- **실제 Syft 바이너리는 이 로컬 분석 환경에 설치되어 있지 않아 실행하지 않았습니다.** GitHub Actions에 실제 스캔 전용 검증을 추가했습니다.
- 아티팩트 변경 감지는 같은 파일의 크기/수정시각 변화와 새로운 classloader/new source 식별에 기반합니다. 같은 크기/같은 mtime으로 덮어쓰는 특수한 상황은 놓칠 수 있으며, 클래스 언로드를 자동 감지하지 않습니다.
- 기존 rc16 바이너리·Phase34 성능 승인 결과는 **새 Phase35 바이너리의 운영 승인으로 이전되지 않습니다.**
