# Phase35 Windows Syft Mock Hotfix

## 원인

`test_phase35_events.py`의 모의 `syft-mock`는 첫 줄에 `#!/usr/bin/env python3`가 있는 Python 텍스트 파일입니다. Linux에서는 이를 실행 파일로 처리할 수 있지만, Windows의 `subprocess.run([mock_path, ...])`에서는 실행 파일 형식 오류(`WinError 193`)가 발생할 수 있습니다. `phase35_syft_worker.py`는 예외를 `failures`에 담고 `scanned=[]`로 반환하므로, 두 테스트가 실패했습니다.

## 변경 범위

- `collector/phase35_syft_worker.py`: `syft` 인자로 실행 파일 문자열 또는 실행 인자 리스트를 허용합니다. 테스트 시 `[sys.executable, 'syft-mock.py']`, 운영 시 기존 `syft`/`syft.exe` 문자열을 그대로 사용합니다. `shell=True`를 사용하지 않습니다.
- `collector/tests/test_phase35_events.py`: Python 모의 Syft를 Windows/Linux 모두 Python 인터프리터로 실행하도록 변경합니다. 실제 Syft를 설치하지 않아도 단위 테스트는 실행됩니다.
- **SBOM 생성 정책, CAS SHA-256 검증, SQLite 캐시, API, 영속 큐, Agent 및 운영 배포 정책은 변경하지 않습니다.**

## Windows PowerShell 적용

```powershell
cd D:\roykim\Documents\TestProject\RuntimeSBOM-Agent-Git

git status
Expand-Archive -LiteralPath "$HOME\Downloads\RuntimeSBOM-Phase35-Windows-Syft-Mock-Hotfix.zip" -DestinationPath . -Force

py -3 -m unittest discover -s collector/tests -p "test_phase35_events.py" -v
py -3 -m unittest discover -s collector/tests -p "test_server.py" -v

git diff --check
git diff --stat
git add collector/phase35_syft_worker.py collector/tests/test_phase35_events.py
git commit -m "Fix Phase35 Windows Syft mock execution"
git push origin HEAD
```

기존 Phase35 패치를 **적용한 동일 브랜치** 위에 덮어씁니다. 신규 브랜치를 또 만들 필요는 없습니다.

## 검증 의미

모의 Syft 단위 테스트가 통과해도 실제 Syft CLI가 정상 동작하는지는 별도로 확인해야 합니다. Phase35 GitHub Actions의 `phase35-real-syft` 잡으로 확인하십시오. 운영 배포는 여전히 `HOLD`입니다.
