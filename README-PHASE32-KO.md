# RuntimeSBOM Agent Phase 32 — Sustained JVM Stability & Weak ClassLoader GC (스테이징 전용)

2026-12-01 기준 개발 패치. **기존 Phase26 공식 ASM Agent의 Java 소스를 변경하지 않습니다.**

## 선행 증거

- Phase31 `phase31-retention-evidence-review.zip`의 `retention-audit.json`이 `ELIGIBLE_FOR_HUMAN_REVIEW`이고 운영 배포 `HOLD`여야 합니다.
- Phase26 `phase26-official-exact-binary`의 실제 JAR SHA-256이 Phase31 보고서의 `agentSha256`과 동일해야 합니다. 이전 대화에서 확인된 Phase31 SHA: `f3bf7b98591e5838cbe52f70ef97e5b8184d021ba1297b1d35b4789067a466ed`.
- 기존 Phase29/30 테스트 및 승인 기준을 우회하거나 변경하지 않습니다. NMT 비활성화, 측정 증거 누락, 실행 증거 불일치, 기존 ClassLoader 미회수 시 `HOLD`.

## 무엇을 구현했는가

1. **독립 `LoaderGcProbe` Java Agent:** Tomcat 웹앱에서 `org.apache.commons.lang3.StringUtils`를 로딩하는 클래스 로더를 `WeakReference`와 `ReferenceQueue`로 추적합니다. 강한 참조를 보유하지 않고 `.json` 파일로 관측된 로더 수, 회수 수, 현재 살아 있는 로더의 identityHash를 기록합니다. ASM Agent와 독립적인 관측용 보조 Agent입니다.
2. **지속 부하와 재배포:** 격리된 `CATALINA_BASE`의 Tomcat 9(JDK 11)·Tomcat 10(JDK 17)을 실행하고 반복 undeploy/redeploy, HTTP 200 응답, 실행된 `commons-lang3` PURL·내부 JAR SHA-256·`METHOD_EXECUTED`를 확인합니다.
3. **자원 측정:** 각 재배포 사이클의 NMT Metaspace, GC 후 Heap Histogram, `jstat -gc` Heap·GC 지표, `/proc/<pid>` CPU·RSS 및 HTTP TPS·P95/P99를 수집합니다. `jcmd GC.run`을 강제로 실행하므로 정상적인 운영 부하 패턴과 차이가 있습니다.
4. **독립 Review:** 원본 NMT/Heap Histogram/jstat/WeakReference JSON의 SHA-256과 보고값을 다시 대조합니다. 현재 로더 identityHash가 SBOM의 신규 ClassLoader ID와 같은지도 검증합니다. 기존 Phase31 검토 보고서 및 공식 JAR 해시도 확인합니다.
5. **Fail-closed:** 원본 누락, 클래스 로더 미회수, PURL/계측 누락, HTTP 오류, 메모리 임계 초과, 상위 CI 실패 모두 `HOLD`. **운영 자동 배포 없음.**

## 파일 목록

- `integration/phase32/LoaderGcProbe.java`
- `scripts/phase32-sustained-tomcat.py`
- `scripts/phase32-evidence.py`
- `scripts/phase32-review-gate.py`
- `scripts/phase32-run-preflight.py`
- `scripts/phase32-probe-smoke.py`
- `tests/test_phase32_stability.py`
- `.github/workflows/phase32-jvm-stability.yml`

## GitHub에 패치 적용

Windows PowerShell (패치는 Git 저장소 **루트에** 압축 해제):

```powershell
cd D:\roykim\Documents\TestProject\RuntimeSBOM-Agent-Git
git status
Expand-Archive -LiteralPath "$HOME\Downloads\RuntimeSBOM-Phase32-Long-Running-Stability-Patch.zip" -DestinationPath . -Force
python -m unittest discover -s tests -p 'test_phase32*.py' -v
git diff --stat
git add scripts/phase32-*.py integration/phase32/LoaderGcProbe.java tests/test_phase32_stability.py .github/workflows/phase32-jvm-stability.yml README-PHASE32-KO.md
git commit -m "Add Phase32 sustained Tomcat weak-classloader stability validation"
git push origin main
```

PowerShell 명령 실행 전 기존 작업 트리의 미커밋 변경 사항을 확인하고, 이미 파일이 존재한다면 의도치 않은 덮어쓰기를 피하세요. `git add`에 지정한 파일이 전부 생성됐는지 확인하세요.

## GitHub Actions 실행

워크플로: **Phase32 exact-agent sustained Tomcat and weak-loader GC validation (manual, no deploy)**

입력:

| 항목 | 값 |
| --- | --- |
| `phase26_run_id` | Phase31과 **동일한 공식 ASM Agent SHA**를 생성한 성공한 Phase26 실행 번호. Phase30 실행 화면의 기존 입력값을 참고 |
| `phase31_run_id` | `phase31-retention-evidence-review`가 업로드된 **성공한 Phase31 실행 번호** |
| `duration_minutes` | `15`(진단), `60`(장시간 권장), `120`(확장) |
| `redeploy_cycles` | `6`(진단), `30`(권장), `60`(확장) |

첫 실행은 `15분/6회`를 권장합니다. 성공하면 `60분/30회`로 검증합니다. 두 Tomcat 환경을 **순차적으로** 실행해 Maven Central 동시 다운로드를 줄입니다. 따라서 총 워크플로 소요 시간은 각 환경별 실행 시간에 빌드·재배포 시간을 추가한 수준입니다.

다운로드할 아티팩트:

- `phase32-tomcat9-stability`
- `phase32-tomcat10-stability`
- `phase32-stability-review`

실패 시 관련 로그와 원본 증거가 남도록 했습니다. `retention.json`, `probe-XX.json`, `nmt-XX.txt`, `histogram-XX.txt`, `jstat-XX.txt`를 함께 확인하세요.

## 승인 게이트 임시 기준 (실환경별 재조정 필요)

- 환경당 지정된 6/30/60회 재배포와 전체 부하 시간 충족
- 메서드 계측·정확한 PURL·JAR SHA 검증
- 관측 대상 이전 ClassLoader가 `ReferenceQueue`에서 회수되어야 하며 현 활성 로더 수는 1
- GC 후 Histogram에 웹앱 ClassLoader 1개 관측
- Metaspace 최종·최고 증가량: 2회차 기준 각각 **16MiB 이내**
- RSS 최종 증가량: 2회차 기준 **256MiB 이내**
- GC 후 Heap 사용량 최종 증가량: 2회차 기준 **128MiB 이내**
- HTTP 오류 비율 0%, RAW SHA-256 및 메모리/GC 지표의 원본-보고서 대조 통과
- 상태: `ELIGIBLE_FOR_HUMAN_REVIEW` 또는 `HOLD` 중 하나; 운영은 언제나 `HOLD`

**제한:** 수동 강제 GC와 격리된 테스트 트래픽에서의 회수 관측은 메모리 누수가 절대로 없다는 증명이 아닙니다. 다른 라이브러리와 비동기 작업, 상용 WAS(JEUS/WebLogic), AIX, 장기간 운영 중 고부하 및 실제 트래픽은 미검증입니다. 이 패치만으로 운영 배포 승인을 내리면 안 됩니다.

## 현재까지 직접 수행한 로컬 검증

- 신규 Phase32 Python 단위/승인 검증 24개 통과
- 기존 Phase29·30·31 관련 회귀 테스트 17+26+21개 통과 (총 64개)
- 실제 JDK에서 별도 Java Agent를 로딩하여 모의 웹앱 ClassLoader 4개 생성·4개 GC 회수 검증 통과 (JVM 21, Java 8 classfile major 52)
- 실제 `jstat -gc` 실행 및 지표 파싱 검증 통과
- GitHub Actions의 Tomcat 9/10 장시간/다회 재배포 검증은 **아직 미실행**. Phase32의 스테이징 성공 판정은 현재 미확정.
