# Phase37 재배포 originKey 타임아웃 Hotfix

증상: 30분 Collector 장애 및 50/200 RPS 부하 뒤 `phase36-live-was.py` 232행의 `next_keys` 증거가 제한 시간(70초) 안에 나타나지 않음.

**확정 원인 아님:** 장시간 부하 뒤 event-spool 적체/전달 지연 가능성이 있으나, 새 클래스 로더 계측 누락, 이벤트 드롭, 잘못된 기동 판정 등도 가능함. `202`는 수신 사실만 의미하며 해당 재배포 아티팩트에 새 `originKey`가 기록됐음을 의미하지 않음.

변경점:
- Phase37에서만 새 재배포 Origin Key 감시 상한 70→240초. Phase36 기본값은 그대로 유지.
- Timeout 때 `review.json`의 `redeployDiagnostics`에 최초/관측 키, 일치 아티팩트 수, Tomcat 생존 여부, spool 파일 목록 출력.
- 새 키 검증 조건은 그대로 유지. 키가 끝내 생성되지 않으면 FAIL/HOLD.
- 측정된 부하의 경과시간에 완료 대기 시간까지 포함, 달성 RPS 과대계상 방지.
- 별도 회귀 검증 3개 추가.

적용: ZIP을 저장소 루트에 덮어씌우고 Python 계약 테스트를 실행하세요. 재실행한 Actions의 `phase37-tomcat9-live` 및 `phase37-tomcat10-live` ZIP에 `review.json`과 `tomcat.log`를 확인하세요. 실제 30분 CI 검증을 재실행하기 전에는 PASS로 간주하지 않습니다.
