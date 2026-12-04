# Phase39 — Maven Identity Normalization

## 목적
Phase38에서 발견한 `commons-lang3` / `lang3` 충돌을 JAR 내부 Maven 증거로 판정합니다. 원본 Syft CycloneDX는 원형 그대로 복사하고, 별도 정규화 CycloneDX와 감사 기록을 생성합니다. 운영 배포는 HOLD입니다.

## 판정 원칙
1. Phase37 `review.json`의 승인된 입력(`phase=37`, `status=PASS`, 해당 app)만 허용
2. JAR SHA-256과 원본 SBOM SHA-256이 Phase37 review와 일치해야 함
3. JAR 내부 `META-INF/maven/.../pom.properties`와 `pom.xml`의 Maven GAV가 일치해야 함
4. 그 GAV에 부합하는 Syft `library` 컴포넌트가 정확히 하나 있어야 함
5. 동일 루트 JAR 경로에서 발견한 다른 Maven PURL은 버전 일치 시에만 보수적으로 별칭 정리. 충돌·증거 부족 시 실패
6. 별칭 `bom-ref`는 정식 `bom-ref`로 치환하여 dependency를 갱신하고 자기 자신을 참조하는 순환 연결은 제거하여 감사 기록에 남김
7. 파일 컴포넌트와 SHA 해시 정보는 삭제하지 않음

## 실데이터 평가
Tomcat9/10의 Phase37 증거에서 JAR 속 `pom.properties`와 `pom.xml`은 모두 `org.apache.commons:commons-lang3:3.14.0`을 가리켰습니다. 두 환경 모두 3개 원본 컴포넌트를 2개 정규화 컴포넌트(라이브러리 1 + 파일 증거 1)로 만들었습니다. `org.apache.commons.lang3:lang3:3.14.0`은 별칭 억제로 기록하고 원본에서는 삭제하지 않습니다.

이는 **한 개의 샘플 JAR 정규화 검증 결과**이며, 임의의 모든 JAR 메타데이터를 일반적으로 해결한다는 의미는 아닙니다. 특히 shaded JAR, 복수 POM, 비-Maven 패키지, 중첩 라이브러리, 서로 다른 버전·좌표가 공존하는 경우 자동 병합을 금지합니다. 실제 애플리케이션의 runtime 실행 여부는 추론하지 않습니다.

## Windows 적용
```powershell
cd D:\roykim\Documents\TestProject\RuntimeSBOM-Agent-Git
git switch -c feature/phase39-maven-identity
Expand-Archive -LiteralPath "$HOME\Downloads\RuntimeSBOM-Phase39-Maven-Identity-Patch.zip" -DestinationPath . -Force
py -3 -m unittest discover -s tests -p 'test_phase39_normalize.py' -v
git add scripts/phase39-normalize.py tests/test_phase39_normalize.py .github/workflows/phase39-identity-gate.yml README-PHASE39-KO.md
git commit -m "Add Phase39 evidence-backed Maven identity normalization"
git push -u origin feature/phase39-maven-identity
```

워크플로가 Actions 메뉴에 나타나려면 `phase39-identity-gate.yml`을 main에 병합한 다음 **Phase39 Maven identity normalization (no deploy)**를 수동 실행하고 Phase37 Run ID를 입력하세요. 병합 전에 Files changed를 확인하십시오.

## 생성 파일
`tomcat9-raw.cdx.json`, `tomcat9-normalized.cdx.json`, `tomcat9-audit.json` (Tomcat10도 동일) 및 `phase39-review.json`.

## 남은 작업
- Syft 1.42.3 및 다른 JAR 테스트로 오탐·미탐 검증
- CVE 매핑 결과 전후 비교, CycloneDX 스키마 검증 및 외부 소비자 호환성 검증
- 60분 이상 JVM RSS/메타스페이스/스풀 큐 안정성 검증
- 위 조건 충족 이전 productionDeployment는 HOLD
