# RuntimeSBOM Phase34 — 고정 Heap 기반 RSS 원인 분리 실험

## 왜 필요한가
업로드된 `phase33-rss-nmt-attribution.zip`의 **Tomcat 9 Qualification** 결과를 분석했습니다.
- 200 RPS 첫 회차의 ASM 추가 RSS: **75,052 KiB (73.29 MiB)**, 승인 기준 65,536 KiB (64 MiB) 초과.
- 200 RPS 두 번째 회차의 추가 RSS: 54,852 KiB (53.57 MiB), 기준 통과.
- 200 RPS에서 NMT `Java Heap committed`는 Baseline 256,000 KiB, ASM 308,224~309,248 KiB였습니다.
- NMT `committed`는 RSS도, Heap `used`도 아닙니다. 서로 다른 JVM의 결과이므로 **이 수치만으로 메모리 누수나 근본 원인을 확정할 수 없습니다.**

## 패치의 범위
- **기존** `scripts/phase33-was-performance.py`에 **Phase34 전용** 고정 Heap 옵션만 추가합니다. 일반 Phase33 실행 동작과 SLO는 바꾸지 않습니다.
- `scripts/phase34-fixed-heap.py`: 3개 실행 모드(Baseline, loaded-only, ASM) 모두 새 JVM으로 실행하면서 `-Xms256m -Xmx256m -XX:+UseG1GC`를 적용합니다. 실제 JVM `jcmd VM.flags`로 유효값 확인 후 원본 및 SHA-256을 저장합니다.
- `scripts/phase34-heap-audit.py`: 기존 Phase33의 모든 원본 HTTP·NMT·jstat·SBOM 증거와 **기존 승인 임계치**를 재검증합니다. NMT Java Heap 커밋이 세 모드 모두 정확히 262,144 KiB인지 확인합니다.
- `.github/workflows/phase34-controlled-heap.yml`: Phase26의 **동일한 공식 ASM JAR**과 Phase32 성공 보고서를 내려받아 Tomcat 9/JDK 11, Tomcat 10/JDK 17에서 실행합니다.

## GitHub에 적용
Windows PowerShell에서 저장소 루트로 이동하고 미커밋 변경 사항을 확인하세요.

```powershell
cd D:\roykim\Documents\TestProject\RuntimeSBOM-Agent-Git
git status
Expand-Archive -LiteralPath "$HOME\Downloads\RuntimeSBOM-Phase34-Controlled-Heap-Patch.zip" -DestinationPath . -Force
python -m unittest discover -s tests -p "test_phase34_fixed_heap.py" -v
git diff --stat
git add scripts/phase33-was-performance.py scripts/phase34-fixed-heap.py scripts/phase34-heap-audit.py .github/workflows/phase34-controlled-heap.yml tests/test_phase34_fixed_heap.py README-PHASE34-KO.md PHASE34-BASELINE-FINDINGS.json
git commit -m "Add Phase34 controlled heap RSS attribution"
git push origin main
```

> 주의: `Expand-Archive`는 기존 Phase33 스크립트 한 개를 덮어씁니다. 적용 전에 `git status`에서 미커밋 작업이 없는지 확인하고, `git diff`로 변경 사항을 검토하세요. 기존 프로젝트가 Phase33 CPU interval 패치를 반영한 상태를 기준으로 제작했습니다.

## GitHub Actions 실행
`Actions → Phase34 official-agent fixed-heap RSS isolation (diagnostic only, no deploy) → Run workflow`를 선택합니다.

| 입력 | 값 |
|---|---|
| `phase26_run_id` | `45917978264` (기존 성공한 공식 Agent JAR 실행 번호) |
| `phase32_run_id` | **60분·30회 재배포를 성공한 Phase32 Run ID** (15분 실행 번호가 아님) |

- 두 WAS를 순차적으로 측정하므로 Maven Central 동시 요청을 줄입니다.
- 각 WAS에 50·200 RPS, 2회 반복, 3개 모드를 적용합니다. JVM 기동과 WAR 빌드 시간이 추가됩니다.
- 실행은 **진단**이므로 `review` job이 성공하더라도 `stagingReview`와 `productionDeployment`는 **항상 HOLD**입니다. `diagnosticStatus=COMPLETE`는 **증거 검증을 완료했다**는 뜻이지 **성능 기준을 통과했다**는 뜻이 아닙니다.
- `qualificationVerdict=PASS`는 해당 제한된 고정 Heap 실험에서 기존 TPS/P95/CPU/RSS 기준을 충족했다는 뜻이며, 운영 적합성을 확정하지 않습니다.

## 다운로드할 아티팩트
- `phase34-tomcat9-fixed-heap`
- `phase34-tomcat10-fixed-heap`
- `phase34-controlled-heap-review` (여기에 있는 `review.json`을 먼저 확인)

## 제한 및 안전 조치
- **운영 Agent Java 소스와 공식 ASM JAR은 수정하지 않습니다.** 실제 메모리 최적화는 이 실험으로 원인이 좁혀진 뒤 진행해야 합니다.
- JVM Heap 고정은 실험 목적이며, 본 설정을 운영 기본값으로 적용하라는 권고가 아닙니다.
- 별도의 `Phase33` 성능 적합성 심사 없이 `Phase34` 진단 결과만으로 운영 승인을 내리지 않습니다.
- Java 8/11/17 별도 검증과 JEUS/WebLogic/AIX 실환경 검증은 여전히 미완료입니다.
- 실환경에서 `-Xms256m -Xmx256m`가 애플리케이션에 부적합하면 이번 실험은 메모리 부족으로 실패할 수 있습니다. 시험용 예제 WAR에 한정해 사용합니다.
