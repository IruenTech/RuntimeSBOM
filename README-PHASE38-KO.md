# Phase38 — SBOM Identity Quality & Stability Evidence

Phase37의 실제 Tomcat 9/10 테스트 ZIP을 근거로 **원본 Syft CycloneDX는 수정하지 않고** 품질 평가 보고서를 생성합니다.

## 원칙
- 임시 경로 파일 컴포넌트는 패키지 컴포넌트와 다르므로 이름을 임의 변경하거나 삭제하지 않습니다.
- 동일 JAR 경로에서 발견된 서로 다른 PURL은 잠재적으로 충돌하는 식별 정보이며 **자동 병합하지 않습니다.**
- `review.json`의 SBOM SHA-256, 소스 JAR SHA-256을 검증하고 원본 출처를 추적합니다.
- `HOLD_MANUAL_REVIEW`는 검증 실패가 아니라 근거 부족으로 운영 승인할 수 없다는 뜻입니다.
- 운영 배포는 항상 `HOLD`입니다. 원본 Phase37의 30초×4 부하 구간은 메모리 누수 부재를 입증하지 않습니다.

## 로컬 실행 (저장소 루트)
```powershell
py -3 -m unittest discover -s tests -p "test_phase38_quality.py" -v
py -3 scripts/phase38-quality.py --tomcat9 "$HOME\Downloads\phase37-tomcat9-live.zip" --tomcat10 "$HOME\Downloads\phase37-tomcat10-live.zip" --out results/phase38/quality-review.json
```

## GitHub Actions
`Actions → Phase38 SBOM quality evidence review (no deploy) → Run workflow`에서 Phase37 실행의 numeric Run ID를 입력합니다. 해당 Run ID의 두 Phase37 증거 Artifact가 보존되어 있어야 합니다. 결과 Artifact: `phase38-sbom-quality-review`.

## 안정성 수집 시 입력 형식
`scripts/phase38-stability.py`에 다음의 샘플을 담은 JSON을 전달합니다. `timestampSeconds`는 같은 기준의 단조 증가 시간(초), `rssBytes`는 프로세스 RSS, `queueDepth`는 Agent 큐 잔량, `pid`는 PID 문자열입니다. **최소 13샘플, 60분, 최대 샘플 간격 600초**가 요구됩니다.
```json
{"samples":[{"timestampSeconds":0,"rssBytes":100000000,"queueDepth":0,"pid":"1234"}]}
```
실제 60분 이상의 자료 없이 안정성 PASS를 선언하지 않습니다. 검사가 통과해도 결과는 `OBSERVATION_ONLY`이며 메모리 누수 부재를 증명하지 않습니다.

## Phase37 관측 사실
양쪽 테스트에서 `commons-lang3`와 `lang3`라는 서로 다른 Maven PURL이 동일한 JAR 위치에서 발견되었습니다. 파일 경로로 이름 붙여진 별도 file 컴포넌트도 존재합니다. 정확한 패키지 동일성 여부는 Maven POM, JAR 메타데이터, 패키지 증거 등을 추가 교차검증해야 합니다.

## 주의
이 패치는 저장소 전체가 아닌 증분 패치입니다. 원본 Syft SBOM은 절대 덮어쓰지 않습니다.
