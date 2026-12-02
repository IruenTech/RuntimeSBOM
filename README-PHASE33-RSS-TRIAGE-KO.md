# Phase33 Tomcat9 RSS/NMT Attribution — 독립 진단 패치

이 패치는 **Phase33의 기존 성능 승인 게이트, Java Agent, 측정 원본 데이터를 수정하지 않습니다.**

## 진단 목적

- `RSS_EXTRA_OVER_64MIB_R1_L200` 차단을 독립적으로 재현합니다.
- 리뷰의 RSS 차이와 performance.json의 실제 Baseline/ASM 값이 일치하는지 검증합니다.
- `nmt-...-after.txt` 원본 SHA-256을 다시 검증합니다.
- 같은 부하 구간에서 `NMT Total / Java Heap / Class / GC / Code` 커밋 변화와 RSS 변화를 분리합니다.
- NMT committed는 운영체제 RSS와 다른 지표이며, 이 차이가 바로 메모리 누수의 증거라는 뜻은 아닙니다.

## 이번 결과의 핵심

Tomcat9 1회차 200RPS에서 RSS 차이는 75,052KiB(73.3MiB)로 65,536KiB(64MiB)를 초과했습니다. 해당 구간 NMT Java Heap committed 차이는 52,224KiB(51MiB), NMT 전체 committed 차이는 56,102KiB(54.8MiB)였습니다. Metaspace 차이는 768KiB로 상대적으로 작습니다. 2회차 200RPS의 RSS 차이는 54,852KiB(53.6MiB)로 기준 내였습니다. 표본 2회만으로 성능 개선이나 누수 유무를 단정할 수 없습니다.

## 적용 (PowerShell)

GitHub 저장소에 이 ZIP을 풀어 기존 코드와 병합합니다. 기존 workflow나 승인지표는 덮어쓰지 않습니다.

```powershell
cd D:\roykim\Documents\TestProject\RuntimeSBOM-Agent-Git
Expand-Archive -LiteralPath "$HOME\Downloads\RuntimeSBOM-Phase33-RSS-Attribution-Patch.zip" -DestinationPath . -Force
python -m unittest discover -s tests -p "test_phase33_rss_attribution.py" -v
git add scripts/phase33-rss-attribution.py tests/test_phase33_rss_attribution.py .github/workflows/phase33-rss-attribution.yml README-PHASE33-RSS-TRIAGE-KO.md
git commit -m "Add Phase33 RSS NMT attribution diagnostics"
git push origin main
```

Actions → `Phase33 RSS and NMT attribution diagnostics (manual, never deploy)` → Run workflow → 실패한 Phase33 Qualification **Run ID** 입력. 기존 아티팩트의 보존 기간이 남아 있어야 합니다. 출력: `phase33-rss-nmt-attribution` 아티팩트.

## 권장 후속 시험

Agent 미적용 / loaded-only / ASM의 워밍업 시간을 충분히 확보하고, 전용 스테이징 머신에서 동일한 JVM Heap 설정 및 GC 정책으로 200RPS를 반복 측정하세요. NMT Total, Heap committed/used, RSS를 함께 비교해 변동성을 확인합니다. **64MiB 승인 기준을 완화하거나 초과 기록을 제외하지 마세요.** 메모리 안정성 문제가 해결된 뒤에만 기존 Phase33 qualification을 재실행해야 합니다.
