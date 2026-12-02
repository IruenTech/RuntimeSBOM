# Phase33 CPU 사용량 초과 진단 패치

## 원인 판정 (2026-12-02, smoke 아티팩트)

- Tomcat9: `CPU_PER_REQUEST_GT_2X_R1_L20`, `ASM/Baseline=3.2308`, `Loaded-only/Baseline=3.3847`, `ASM/Loaded-only=0.9545`.
- Tomcat10: `CPU_PER_REQUEST_GT_2X_R1_L20`, `ASM/Baseline=4.7111`, `Loaded-only/Baseline=4.6889`, `ASM/Loaded-only=1.0047`.
- HTTP: 모든 모드 각각 20 RPS × 15초, 300/300 성공, 오류 0. ASM 메서드 진입 401회씩 정상.
- 원본 HTTP/NMT/Jstat/SBOM SHA-256: 각 환경에서 17개 전부 일치.
- 실행 모드 `status: PASS`는 측정 도구가 끝났다는 뜻입니다. Review는 CPU/요청 2배를 초과하면 `HOLD`를 반환합니다. 서로 다른 검증 단계입니다.
- `phase33-was-performance.py`는 `interval=1`로 SBOM 출력을 설정합니다. 로그에 Tomcat9 로딩 전용 24회/ASM 22회, Tomcat10 로딩 전용 23회/ASM 22회 출력이 보입니다. 이것은 **JVM 전체 수명 중 출력 횟수**이며, 15초 측정 구간에서의 정확한 출력 횟수는 아닙니다. 출력 주기가 CPU 증가의 원인일 수 있지만 이 자료만으로 단정할 수 없습니다.

## 수정 범위

- `scripts/phase33-cpu-triage.py`: 기존 Review·성능 보고서의 CPU 시간/요청을 3모드로 비교하고 JSON 진단 보고서 생성. 압축 ZIP 또는 디렉터리를 입력할 수 있음. 원본 보고서 해시도 기록.
- `.github/workflows/phase33-enterprise-qualification.yml`: `review` Job 완료 시 CPU 진단 JSON을 `phase33-enterprise-review`에 추가하고 콘솔에도 CPU 배율 표시. 원본 Gate 결과는 변경하지 않음.
- `tests/test_phase33_cpu_triage.py`: 정상, 누락, CPU 데이터 오류, ZIP, Review 연결 테스트 5개.

**중요: 이 패치는 CPU 오버헤드를 줄이거나 기존 2배 기준을 완화하지 않습니다.** 수치가 2배를 넘으면 `HOLD`가 정상입니다. 실제 JVM 메모리 안전성·배포 승인을 보장하지 않습니다.

## Windows PowerShell 적용

```powershell
cd D:\roykim\Documents\TestProject\RuntimeSBOM-Agent-Git

git status
Expand-Archive -LiteralPath "$HOME\Downloads\RuntimeSBOM-Phase33-CPU-Triage-Patch.zip" -DestinationPath . -Force
python -m unittest discover -s tests -p "test_phase33_cpu_triage.py" -v
git diff --stat
git add scripts/phase33-cpu-triage.py tests/test_phase33_cpu_triage.py .github/workflows/phase33-enterprise-qualification.yml README-PHASE33-CPU-TRIAGE-KO.md
git commit -m "Report Phase33 baseline vs loaded vs ASM CPU overhead"
git push origin main
```

## 로컬 분석 실행

세 아티팩트 ZIP이 현재 폴더에 있는 경우:

```powershell
python scripts/phase33-cpu-triage.py `
  --tomcat9 .\phase33-tomcat9-performance.zip `
  --tomcat10 .\phase33-tomcat10-performance.zip `
  --review .\phase33-enterprise-review.zip `
  --out .\phase33-cpu-triage.json
```

## 다음 실험 (별도 승인 필수)

동일 트래픽에서 **Agent 미적용 / loaded-only / ASM** 세 모드를 충분한 워밍업 후 여러 차례 측정합니다. `interval=1` 주기와 현실적인 SBOM 내보내기 주기의 비교를 별도 실험으로 고려하되, 임계치 변경이나 출력 주기 단축만으로 문제를 해결했다고 주장하지 마세요. CPU 사용량이 지속해서 높으면 백그라운드 스냅샷·파일 I/O·PURL 프로빙·계측을 각각 프로파일링해 분리합니다. GitHub 공유 러너의 15초 결과로 운영 성능 적합성을 결정하지 않습니다.

원본 Phase33 최종 승인 게이트의 `SMOKE_ONLY_NOT_QUALIFICATION`도 변경하지 않습니다. 운영 배포는 `HOLD`입니다.
