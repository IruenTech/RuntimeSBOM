# Phase37 — Event-driven Agent Enterprise Qualification

**운영 배포 승인 아님.** GitHub Actions의 loopback Tomcat에서 Phase36 전체 보안 회귀를 유지하며, 실제 30분 Collector 장애 및 HTTP 50/200 RPS 부하를 측정합니다. `productionDeployment=HOLD`는 판정과 관계없이 고정입니다.

## 범위

- Tomcat 9 / JDK 11 및 Tomcat 10 / JDK 17: 한 번 빌드한 Phase35 Agent JAR의 SHA-256 일치 검사
- 최초 Collector 미기동 상태를 유지한 채 각각 50 RPS와 200 RPS 테스트(기본 각 30초), 총 장애 시간 1800초 이상 확인
- 30분 후 Collector 가동, 영속 큐 재전송, 메서드 이벤트, Syft 캐시 및 동일 WAR 재배포 중복 스캔 방지 검증
- 복구 직후에도 50 RPS와 200 RPS 부하 프로필 반복
- 완료 RPS, 성공/오류 건수, 클라이언트 관측 P95 응답시간, Tomcat JVM 프로세스 VmRSS를 JSON으로 저장
- Fail-closed 게이트: 성공/제공 요청 비율 95% 이상, 실제 성공 RPS가 목표치의 95% 이상, P95 1000ms 이하, VmRSS 512MiB 이하, 기존 Phase36 계약 PASS

**주의:** 상기 수치는 이번 실험에서 정한 진단 임계치이지, 사용자가 승인한 운영 SLO가 아닙니다. 30분 동안 HTTP 트래픽을 지속시키는 테스트가 아니라, 30분 Collector 장애 *안에* 지정된 부하 구간을 두는 테스트입니다. CPU 사용률/Agent 오버헤드 기준선, mTLS, 운영 HA, 조직 보안 승인까지 검증하는 것은 아닙니다.

## 적용

Phase36이 성공한 **동일 저장소**에서 새 브랜치 생성 후 ZIP을 저장소 루트에 덮어씌웁니다.

```powershell
cd D:\roykim\Documents\TestProject\RuntimeSBOM-Agent-Git
git switch -c feature/phase37-enterprise-qualification
Expand-Archive -LiteralPath "$HOME\Downloads\RuntimeSBOM-Phase37-Enterprise-Qualification-Patch.zip" -DestinationPath . -Force
py -3 -m unittest discover -s tests -p "test_phase37_contract.py" -v
py -3 -m unittest discover -s tests -p "test_phase36_contract.py" -v
py -3 -m unittest discover -s collector/tests -p "test_phase35_events.py" -v
git diff --check
git add scripts/phase36-live-was.py scripts/phase37-live-was.py scripts/phase37-review.py tests/test_phase37_contract.py .github/workflows/phase37-enterprise-qualification.yml README-PHASE37-KO.md
git commit -m "Add Phase37 30m Collector outage and HTTP load qualification"
git push -u origin feature/phase37-enterprise-qualification
```

GitHub → Actions → **Phase37 enterprise outage and load qualification (no deploy)**에서 Push 실행을 확인합니다. 기본 브랜치 병합 전에는 `workflow_dispatch` 버튼이 없을 수 있습니다.

## 증거

- `phase37-tomcat9-live`, `phase37-tomcat10-live`: 각 `review.json`, HTTP/Syft/Tomcat/Collector 진단 기록
- `phase37-live-security-review`: 최종 통합 `review.json`과 `failures`

Phase37의 단위 테스트가 PASS해도 **실제 30분 CI 검증 PASS를 의미하지 않습니다.** 실제 워크플로 완료 전 상태는 `qualificationVerdict=NOT_RUN`입니다. 독립 파일 `phase37-review.py`는 CI에서 수집된 전체 증거에만 PASS를 부여하며 `productionDeployment=HOLD`를 유지합니다.

## 한계 및 안전성

Phase36에서 사용한 `phase22-install-tomcat.sh`와 공식 Syft 액션을 재사용합니다. 재현 가능한 운영 승인 이전에 Syft 실행파일 버전/해시 pinning 및 부하 중 CPU 프로파일링, 기준선 대비 성능 회귀, 큐 상한/디스크 부족, 장애 복구 시 중복·유실 이벤트 정량 검증이 필요합니다. 이 패치에는 운영 시스템 접근/자동 배포 기능이 없습니다.
